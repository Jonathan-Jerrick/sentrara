"""The review queue, disputes and answer-quality reports. Every reason is a code
from a fixed list: a reason someone typed would be message text at rest."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import any_, func, literal, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import BadRequest, Conflict, NotFound
from app.core.schema import one_of
from app.db.models import (
    CONFIRM_REASONS,
    OVERTURN_REASONS,
    REVIEW_SOURCES,
    REVIEW_STATUSES,
    Application,
    CallRecord,
    Dispute,
    Member,
    Policy,
    ReviewItem,
)
from app.deps import SessionDep, client_ip
from app.modules.audit.events import record
from app.modules.gateway.deps import Caller, CallerDep, enforce_rate_limit
from app.modules.identity.deps import Actor, Scoped, application_scope, require
from app.modules.identity.permissions import Permission
from app.modules.ledger.router import Traffic
from app.modules.review import held, service
from app.modules.webhooks import service as webhooks
from app.providers.registry import DEMO

review_router = APIRouter(prefix="/api/v1/review", tags=["review"])
dispute_router = APIRouter(tags=["gateway"])
support_router = APIRouter(
    prefix="/api/v1/applications/{application_id}/calls/{call_id}", tags=["review"]
)

DisputeReason = Literal[
    "own_account_number", "did_not_mean_that", "real_question", "answer_wrong", "other"
]
ReviewReason = Literal[
    "correct",
    "not_enough_evidence",
    "false_positive_account_number",
    "false_positive_other",
    "detector_error",
    "rule_too_broad",
]


class DisputeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: DisputeReason
    # The company's customer id, when not sent as `x-sentrara-user`.
    user: str | None = Field(default=None, min_length=1, max_length=200)


class SupportDisputeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: DisputeReason


class DisputeOut(BaseModel):
    id: str
    call_id: str
    status: str
    reason: str
    filed_by: str
    created_at: str
    resolved_at: str | None


class QualityOut(BaseModel):
    id: str
    call_id: str
    status: str


class DecisionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["confirm", "overturn"]
    reason: ReviewReason


class ItemOut(BaseModel):
    id: str
    call_id: str
    application_id: str
    application: str | None
    source: str
    status: str
    outcome_at_call: str
    policy_id: str | None
    policy: str | None
    policy_version: int | None
    rules: list[str]
    detectors: list[str]
    dispute_id: str | None
    dispute_reason: str | None
    created_at: str
    reason: str | None
    reviewer: str | None
    decided_at: str | None


class ItemPage(BaseModel):
    items: list[ItemOut]
    total: int
    limit: int
    offset: int


class ItemDetail(ItemOut):
    evidence: dict[str, Any]
    # Every other item on the same call: one decision settles all the open ones.
    related: list[ItemOut]


def _dispute_out(dispute: Dispute) -> DisputeOut:
    return DisputeOut(
        id=str(dispute.id),
        call_id=str(dispute.call_id),
        status=dispute.status,
        reason=dispute.reason,
        filed_by=dispute.filed_by,
        created_at=dispute.created_at.isoformat(),
        resolved_at=dispute.resolved_at.isoformat() if dispute.resolved_at else None,
    )


async def _file_dispute(
    session: AsyncSession,
    call: CallRecord,
    reason: str,
    *,
    customer_id: str,
    member: uuid.UUID | None,
) -> Dispute:
    dispute = Dispute(
        organization_id=call.organization_id,
        application_id=call.application_id,
        call_id=call.call_id,
        customer_id=customer_id,
        reason=reason,
        is_test=call.is_test,
        demo=call.provider == DEMO.id,
        filed_by="support" if member else "customer",
        filed_by_member=member,
    )
    try:
        # A savepoint, so the unique index's refusal is a 409 and not a
        # broken transaction.
        async with session.begin_nested():
            session.add(dispute)
            await session.flush()
    except IntegrityError:
        raise Conflict("This call already has an open dispute.") from None
    await session.refresh(dispute)
    await service.queue(
        session, service.from_call(call, "dispute", dispute_id=dispute.id, raised_by=member)
    )
    return dispute


# ---------------------------------------------------------------------------
# the customer, through the company's app
# ---------------------------------------------------------------------------


@dispute_router.post(
    "/v1/calls/{call_id}/disputes",
    response_model=DisputeOut,
    status_code=201,
    summary="A customer disputes how a call was handled",
)
async def customer_dispute(
    call_id: uuid.UUID,
    body: DisputeIn,
    request: Request,
    caller: CallerDep,
    session: SessionDep,
) -> DisputeOut:
    await enforce_rate_limit(caller)
    raw = request.headers.get("x-sentrara-user") or body.user
    customer = str(raw).strip()[:200] if raw else ""
    if not customer:
        raise BadRequest("Name the customer with `x-sentrara-user` or `user`.", param="user")
    # Another application's call, another customer's call and no call at all
    # get the same answer: telling them apart would confirm the call exists.
    call = (
        await session.execute(
            select(CallRecord).where(
                CallRecord.call_id == call_id,
                CallRecord.organization_id == caller.application.organization_id,
                CallRecord.application_id == caller.application.id,
                CallRecord.customer_id == customer,
            )
        )
    ).scalar_one_or_none()
    if call is None:
        return await _dispute_unwritten(session, caller, call_id, customer, body.reason)
    dispute = await _file_dispute(session, call, body.reason, customer_id=customer, member=None)
    return _dispute_out(dispute)


@dispute_router.get(
    "/v1/calls/{call_id}/disputes",
    response_model=DisputeOut,
    summary="Where a customer's dispute of a call stands",
)
async def customer_dispute_status(
    call_id: uuid.UUID,
    request: Request,
    caller: CallerDep,
    session: SessionDep,
    user: Annotated[str | None, Query(min_length=1, max_length=200)] = None,
) -> DisputeOut:
    """For the company's app to show its customer: open, upheld (the call was a
    mistake) or rejected. The same 404 for another customer's call as for none."""
    await enforce_rate_limit(caller)
    raw = request.headers.get("x-sentrara-user") or user
    customer = str(raw).strip()[:200] if raw else ""
    if not customer:
        raise BadRequest("Name the customer with `x-sentrara-user` or `user`.", param="user")
    dispute = (
        await session.execute(
            select(Dispute)
            .where(
                Dispute.call_id == call_id,
                Dispute.organization_id == caller.application.organization_id,
                Dispute.application_id == caller.application.id,
                Dispute.customer_id == customer,
            )
            .order_by(Dispute.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if dispute is not None:
        return _dispute_out(dispute)
    waiting = (
        await held.peek(call_id)
        if await held.owns(call_id, caller.application.id, customer)
        else None
    )
    if waiting is None:
        raise NotFound("No dispute for this call and customer.")
    return DisputeOut(
        id=str(waiting.id),
        call_id=str(call_id),
        status="open",
        reason=waiting.reason,
        filed_by="customer",
        created_at=waiting.created_at.isoformat(),
        resolved_at=None,
    )


async def _dispute_unwritten(
    session: AsyncSession, caller: Caller, call_id: uuid.UUID, customer: str, reason: str
) -> DisputeOut:
    """A dispute for this customer's own call of the last ten minutes that the
    worker has not written yet: held, and filed when the record arrives."""
    if not await held.owns(call_id, caller.application.id, customer):
        raise NotFound("No such call for this customer.")
    hold = await held.hold(call_id, reason)
    if hold is None:
        raise Conflict("This call already has an open dispute.")
    call = await _written(session, caller, call_id, customer)
    if call is not None and (mine := await held.claim(call_id)) is not None:
        # Written in the meantime, and the worker had not filed it: file it here.
        try:
            async with session.begin_nested():
                session.add(held.dispute_for(call, mine))
                await session.flush()
        except IntegrityError:
            raise Conflict("This call already has an open dispute.") from None
        await service.queue(
            session, service.from_call(call, "dispute", dispute_id=mine.id, raised_by=None)
        )
    return DisputeOut(
        id=str(hold.id),
        call_id=str(call_id),
        status="open",
        reason=reason,
        filed_by="customer",
        created_at=hold.created_at.isoformat(),
        resolved_at=None,
    )


async def _written(
    session: AsyncSession, caller: Caller, call_id: uuid.UUID, customer: str
) -> CallRecord | None:
    return (
        await session.execute(
            select(CallRecord).where(
                CallRecord.call_id == call_id,
                CallRecord.organization_id == caller.application.organization_id,
                CallRecord.application_id == caller.application.id,
                CallRecord.customer_id == customer,
            )
        )
    ).scalar_one_or_none()


# ---------------------------------------------------------------------------
# support, from the call page
# ---------------------------------------------------------------------------


async def _call(session: AsyncSession, scope: Scoped, call_id: uuid.UUID) -> CallRecord:
    call = (
        await session.execute(
            select(CallRecord).where(
                CallRecord.call_id == call_id,
                CallRecord.organization_id == scope.application.organization_id,
                CallRecord.application_id == scope.application.id,
            )
        )
    ).scalar_one_or_none()
    if call is None:
        raise NotFound("No such call.")
    return call


@support_router.post(
    "/disputes", response_model=DisputeOut, status_code=201, summary="File a dispute for a customer"
)
async def support_dispute(
    call_id: Annotated[uuid.UUID, Path()],
    body: SupportDisputeIn,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.DISPUTES_FILE)],
    session: SessionDep,
) -> DisputeOut:
    call = await _call(session, scope, call_id)
    if not call.customer_id:
        raise BadRequest("This call has no customer to file a dispute for.")
    dispute = await _file_dispute(
        session, call, body.reason, customer_id=call.customer_id, member=scope.actor.member.id
    )
    record(
        session,
        organization_id=scope.actor.organization_id,
        member_id=scope.actor.member.id,
        action="dispute.filed",
        target_type="call",
        target_id=call.call_id,
        after={"dispute_id": str(dispute.id), "reason": body.reason},
        ip=client_ip(request),
    )
    return _dispute_out(dispute)


@support_router.post(
    "/quality-reports",
    response_model=QualityOut,
    status_code=201,
    summary="Report a poor answer for review",
)
async def quality_report(
    call_id: Annotated[uuid.UUID, Path()],
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.DISPUTES_FILE)],
    session: SessionDep,
) -> QualityOut:
    call = await _call(session, scope, call_id)
    item_id = await service.queue(
        session, service.from_call(call, "quality_report", raised_by=scope.actor.member.id)
    )
    if item_id is None:
        raise Conflict("This call already has an open answer-quality report.")
    record(
        session,
        organization_id=scope.actor.organization_id,
        member_id=scope.actor.member.id,
        action="review.quality_reported",
        target_type="call",
        target_id=call.call_id,
        after={"review_item_id": str(item_id)},
        ip=client_ip(request),
    )
    return QualityOut(id=str(item_id), call_id=str(call.call_id), status="open")


# ---------------------------------------------------------------------------
# the queue
# ---------------------------------------------------------------------------


async def _names(session: AsyncSession, key: Any, value: Any, ids: set[Any]) -> dict[Any, str]:
    if not ids:
        return {}
    rows = await session.execute(select(key, value).where(key.in_(ids)))
    return {k: v for k, v in rows.tuples().all()}


async def _rows(session: AsyncSession, items: list[ReviewItem]) -> list[ItemOut]:
    app_names = await _names(
        session, Application.id, Application.name, {i.application_id for i in items}
    )
    policy_names = await _names(
        session, Policy.id, Policy.display_name, {i.policy_id for i in items if i.policy_id}
    )
    reasons = await _names(
        session, Dispute.id, Dispute.reason, {i.dispute_id for i in items if i.dispute_id}
    )
    names = await _names(
        session, Member.id, Member.username, {i.reviewer_id for i in items if i.reviewer_id}
    )
    return [
        ItemOut(
            id=str(i.id),
            call_id=str(i.call_id),
            application_id=str(i.application_id),
            application=app_names.get(i.application_id),
            source=i.source,
            status=i.status,
            outcome_at_call=i.outcome_at_call,
            policy_id=str(i.policy_id) if i.policy_id else None,
            policy=policy_names.get(i.policy_id) if i.policy_id else None,
            policy_version=i.policy_version,
            rules=list(i.rules),
            detectors=list(i.detectors),
            dispute_id=str(i.dispute_id) if i.dispute_id else None,
            dispute_reason=reasons.get(i.dispute_id) if i.dispute_id else None,
            created_at=i.created_at.isoformat(),
            reason=i.reason,
            reviewer=names.get(i.reviewer_id) if i.reviewer_id else None,
            decided_at=i.decided_at.isoformat() if i.decided_at else None,
        )
        for i in items
    ]


@review_router.get("/items", response_model=ItemPage, summary="The review queue")
async def list_items(
    actor: Annotated[Actor, require(Permission.REVIEW_READ)],
    session: SessionDep,
    source: Annotated[
        str | None, Query(max_length=16, json_schema_extra=one_of(REVIEW_SOURCES))
    ] = None,
    status: Annotated[
        str | None, Query(max_length=16, json_schema_extra=one_of(REVIEW_STATUSES))
    ] = "open",
    application_id: uuid.UUID | None = None,
    detector: Annotated[str | None, Query(max_length=64)] = None,
    rule: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
) -> ItemPage:
    where = [ReviewItem.organization_id == actor.organization_id]
    if source:
        if source not in REVIEW_SOURCES:
            raise BadRequest("Unknown source.", param="source")
        where.append(ReviewItem.source == source)
    if status:
        if status not in REVIEW_STATUSES:
            raise BadRequest("Unknown status.", param="status")
        where.append(ReviewItem.status == status)
    if application_id:
        where.append(ReviewItem.application_id == application_id)
    # The columns are the generic ARRAY type, which has no contains(); ANY works on it.
    if detector:
        where.append(literal(detector) == any_(ReviewItem.detectors))
    if rule:
        where.append(literal(rule) == any_(ReviewItem.rules))
    total = (
        await session.execute(select(func.count()).select_from(ReviewItem).where(*where))
    ).scalar_one()
    items = (
        (
            await session.execute(
                select(ReviewItem)
                .where(*where)
                .order_by(ReviewItem.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    return ItemPage(
        items=await _rows(session, list(items)), total=total, limit=limit, offset=offset
    )


async def _item(session: AsyncSession, actor: Actor, item_id: uuid.UUID) -> ReviewItem:
    item = (
        await session.execute(
            select(ReviewItem).where(
                ReviewItem.id == item_id, ReviewItem.organization_id == actor.organization_id
            )
        )
    ).scalar_one_or_none()
    if item is None:
        raise NotFound("No such review item.")
    return item


@review_router.get(
    "/items/{item_id}", response_model=ItemDetail, summary="One item and its evidence"
)
async def get_item(
    item_id: uuid.UUID,
    actor: Annotated[Actor, require(Permission.REVIEW_READ)],
    session: SessionDep,
) -> ItemDetail:
    item = await _item(session, actor, item_id)
    others = (
        (
            await session.execute(
                select(ReviewItem)
                .where(
                    ReviewItem.organization_id == actor.organization_id,
                    ReviewItem.call_id == item.call_id,
                    ReviewItem.id != item.id,
                )
                .order_by(ReviewItem.created_at)
            )
        )
        .scalars()
        .all()
    )
    (row, *related) = await _rows(session, [item, *others])
    return ItemDetail(
        **row.model_dump(), evidence=await service.evidence(session, item), related=related
    )


@review_router.post(
    "/items/{item_id}/decision", response_model=ItemOut, summary="Confirm or overturn"
)
async def decide(
    item_id: uuid.UUID,
    body: DecisionIn,
    request: Request,
    actor: Annotated[Actor, require(Permission.REVIEW_DECIDE)],
    session: SessionDep,
) -> ItemOut:
    allowed = CONFIRM_REASONS if body.decision == "confirm" else OVERTURN_REASONS
    if body.reason not in allowed:
        raise BadRequest(
            f"To {body.decision}, the reason is one of: {', '.join(allowed)}.", param="reason"
        )
    item = await _item(session, actor, item_id)
    if item.source == service.SUSPENSION:
        raise Conflict(
            "A proposed suspension is confirmed or dismissed by Support, an Admin or the "
            "Owner, from the customer's page."
        )
    if item.status != "open":
        raise Conflict("This item has already been decided.")
    # One answer per call: a flag and a dispute on the same call are settled
    # together, so two reviewers cannot reach opposite answers.
    items = (
        (
            await session.execute(
                select(ReviewItem)
                .where(
                    ReviewItem.organization_id == actor.organization_id,
                    ReviewItem.call_id == item.call_id,
                    ReviewItem.status == "open",
                    # A proposal is decided apart, by the people who suspend.
                    ReviewItem.source != service.SUSPENSION,
                )
                .with_for_update()
            )
        )
        .scalars()
        .all()
    )
    now = datetime.now(UTC)
    status = "confirmed" if body.decision == "confirm" else "overturned"
    for each in items:
        each.status = status
        each.reason = body.reason
        each.reviewer_id = actor.member.id
        each.decided_at = now
        if each.dispute_id is not None:
            dispute = await session.get(Dispute, each.dispute_id)
            if dispute is not None and dispute.status == "open":
                # The customer was right when the call's handling is overturned.
                dispute.status = "upheld" if status == "overturned" else "rejected"
                dispute.resolved_at = now
                if await webhooks.enqueue(
                    session,
                    organization_id=dispute.organization_id,
                    application_id=dispute.application_id,
                    kind="dispute.resolved",
                    is_test=dispute.is_test,
                    data={
                        "dispute_id": str(dispute.id),
                        "call_id": str(dispute.call_id),
                        "customer_id": dispute.customer_id,
                        "outcome": dispute.status,
                        "reason_code": dispute.reason,
                    },
                ):
                    dispute.resolution_notified_at = now
        record(
            session,
            organization_id=actor.organization_id,
            member_id=actor.member.id,
            action=f"review.{status}",
            target_type="review_item",
            target_id=each.id,
            before={"status": "open"},
            after={
                "status": status,
                "reason": body.reason,
                "source": each.source,
                "call_id": str(each.call_id),
            },
            ip=client_ip(request),
        )
    if status == "overturned":
        call = (
            await session.execute(
                select(CallRecord).where(
                    CallRecord.call_id == item.call_id,
                    CallRecord.organization_id == actor.organization_id,
                )
            )
        ).scalar_one_or_none()
        if call is not None:
            await service.lift_on_overturn(
                session, call, member_id=actor.member.id, item_id=item.id
            )
            await service.uncount(session, call)
    await session.flush()
    (row,) = await _rows(session, [item])
    return row


@review_router.get("/metrics", summary="Disputes per 1,000 calls and overturn rates")
async def review_metrics(
    actor: Annotated[Actor, require(Permission.REVIEW_READ)],
    session: SessionDep,
    days: Annotated[int, Query(ge=1, le=365)] = 30,
    application_id: uuid.UUID | None = None,
    traffic: Traffic = "all",
) -> dict[str, Any]:
    return await service.metrics(
        session,
        actor.organization_id,
        days=days,
        application_id=application_id,
        traffic=traffic,
    )
