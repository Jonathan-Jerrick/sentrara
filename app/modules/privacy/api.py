"""`/v1/customers/{customer_id}/data-requests`: the company's app asks, for its
customer, for their data, its erasure, or an end to training use. Authenticated
by the application's key; the access report is fetched here once and never shown
on any staff page."""

from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Path
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import Conflict, Forbidden, Gone, NotFound
from app.db.models import DataRequest, EndUser
from app.deps import SessionDep
from app.modules.audit.events import record
from app.modules.gateway.deps import Caller, CallerDep, enforce_rate_limit
from app.modules.privacy import service

router = APIRouter(tags=["gateway"])

CustomerId = Annotated[str, Path(min_length=1, max_length=200)]


class Open(BaseModel):
    model_config = {"extra": "forbid"}

    type: Literal["access", "erasure", "withdraw_consent"]


class RequestOut(BaseModel):
    id: str
    type: str
    status: str
    created_at: str
    decided_at: str | None
    completed_at: str | None
    # True while an access report is waiting to be fetched.
    report_ready: bool
    report_expires_at: str | None


def out(request: DataRequest) -> RequestOut:
    return RequestOut(
        id=str(request.id),
        type=request.type,
        status=request.status,
        created_at=request.created_at.isoformat(),
        decided_at=request.decided_at.isoformat() if request.decided_at else None,
        completed_at=request.completed_at.isoformat() if request.completed_at else None,
        report_ready=request.status == "ready",
        report_expires_at=request.report_expires_at.isoformat()
        if request.report_expires_at and request.status == "ready"
        else None,
    )


def _live(caller: Caller) -> None:
    # A test key exercises the integration; it must not touch a real customer's data.
    if caller.is_test:
        raise Forbidden("Data requests need a live key.")


async def _customer(session: AsyncSession, caller: Caller, external: str) -> EndUser:
    found = (
        await session.execute(
            select(EndUser).where(
                EndUser.organization_id == caller.application.organization_id,
                EndUser.application_id == caller.application.id,
                EndUser.external_id == external.strip(),
            )
        )
    ).scalar_one_or_none()
    if found is None:
        raise NotFound("No such customer in this application.")
    return found


async def _request(
    session: AsyncSession, caller: Caller, external: str, request_id: uuid.UUID
) -> DataRequest:
    found = (
        await session.execute(
            select(DataRequest).where(
                DataRequest.id == request_id,
                DataRequest.organization_id == caller.application.organization_id,
                DataRequest.application_id == caller.application.id,
            )
        )
    ).scalar_one_or_none()
    # Once erased, the request no longer carries the customer id: its id alone finds it.
    erased = found is not None and found.type == "erasure" and found.status == "completed"
    if found is None or (found.customer_id != external.strip() and not erased):
        raise NotFound("No such data request.")
    return found


@router.post(
    "/v1/customers/{customer_id}/data-requests",
    response_model=RequestOut,
    status_code=201,
    summary="Ask for a customer's data, its erasure, or an end to training use",
)
async def open_request(
    customer_id: CustomerId, body: Open, caller: CallerDep, session: SessionDep
) -> RequestOut:
    await enforce_rate_limit(caller)
    _live(caller)
    customer = await _customer(session, caller, customer_id)
    if body.type != "withdraw_consent" and await service.pending_of(session, customer, body.type):
        raise Conflict(f"This customer already has an open {body.type} request.")
    request = await service.open_request(session, customer, body.type, opened_by="application")
    record(
        session,
        organization_id=customer.organization_id,
        member_id=None,
        action=f"data_request.{'consent_withdrawn' if body.type == 'withdraw_consent' else 'opened'}",
        target_type="end_user",
        target_id=customer.id,
        after={"data_request_id": str(request.id), "type": body.type, "by": "application"},
    )
    return out(request)


@router.get(
    "/v1/customers/{customer_id}/data-requests/{request_id}",
    response_model=RequestOut,
    summary="A data request's status",
)
async def request_status(
    customer_id: CustomerId, request_id: uuid.UUID, caller: CallerDep, session: SessionDep
) -> RequestOut:
    await enforce_rate_limit(caller)
    _live(caller)
    return out(await _request(session, caller, customer_id, request_id))


@router.get(
    "/v1/customers/{customer_id}/data-requests/{request_id}/report",
    summary="The access report, once, within 7 days of approval",
)
async def fetch_report(
    customer_id: CustomerId, request_id: uuid.UUID, caller: CallerDep, session: SessionDep
) -> dict[str, Any]:
    await enforce_rate_limit(caller)
    _live(caller)
    request = await _request(session, caller, customer_id, request_id)
    if request.type != "access":
        raise NotFound("Only an access request has a report.")
    if request.status == "pending":
        raise Conflict("The report is not ready: the request is waiting for a decision.")
    if request.status != "ready":
        raise Gone("This report was already fetched, has expired, or was not approved.")
    report = await service.open_report(session, request)
    record(
        session,
        organization_id=request.organization_id,
        member_id=None,
        action="data_request.report_fetched",
        target_type="data_request",
        target_id=request.id,
        after={"delivered": report is not None},
    )
    await session.commit()
    if report is None:
        raise Gone("This report can no longer be opened.")
    return report
