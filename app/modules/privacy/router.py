"""The Privacy page's API: training on or off and retention (Owner; the Privacy
officer recommends), consent share, training text held, data requests with their
decisions, the erasure log, training runs and sub-processors. Staff see types,
counts and dates; no route here returns an access report or any text."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import BadRequest, Conflict, NotFound
from app.db.models import (
    APPROVE_REASONS,
    REJECT_REASONS,
    Application,
    DataRequest,
    EndUser,
    Erasure,
    Member,
    Organization,
    TrainingRun,
    TrainingRunOrganization,
    TrainingSample,
)
from app.deps import SessionDep, client_ip
from app.modules.audit.events import record
from app.modules.identity.deps import Actor, Scoped, application_scope, require, require_step_up
from app.modules.identity.permissions import Permission
from app.modules.privacy import keys, service

router = APIRouter(prefix="/api/v1/privacy", tags=["privacy"])
customer_router = APIRouter(
    prefix="/api/v1/applications/{application_id}/customers/{customer_id}", tags=["privacy"]
)

# As the PRD lists them: who processes the company's data on Sentrara's behalf.
SUBPROCESSORS = (
    {
        "name": "Amazon Web Services",
        "purpose": "Hosting: the gateway, database and backups",
        "location": "India (Hyderabad, ap-south-2)",
    },
    {
        "name": "Groq",
        "purpose": (
            "Model provider for applications that connect it; receives customer messages "
            "after your redaction rules"
        ),
        "location": "United States",
    },
    {
        "name": "DuckDNS",
        "purpose": "Hostname for the website and API; receives no customer data",
        "location": "Netherlands",
    },
)


class Settings(BaseModel):
    training_enabled: bool
    retention_days: int
    training_retention_days: int
    training_key_configured: bool
    recommendation: dict[str, Any] | None


class Consent(BaseModel):
    consenting: int
    active: int
    share: float | None


class Stored(BaseModel):
    samples: int
    customers: int
    oldest: str | None


class RequestRow(BaseModel):
    id: str
    application: str
    customer_id: str
    type: str
    status: str
    opened_by: str
    counts: dict[str, int]
    created_at: str
    decided_at: str | None
    decided_by: str | None
    reason: str | None
    completed_at: str | None
    report_expires_at: str | None


class ErasureRow(BaseModel):
    id: str
    application: str
    erased_at: str
    approved_by: str | None
    kinds: list[str]
    counts: dict[str, int]
    # Training bundles exported before the erasure that hold this customer's samples.
    bundles: list[dict[str, str]]


class RunRow(BaseModel):
    id: str
    recorded_at: str
    samples_from_you: int
    samples: int
    model_versions: dict[str, Any]


class Overview(BaseModel):
    settings: Settings
    consent: Consent
    stored: Stored
    requests: dict[str, int]
    runs: list[RunRow]
    subprocessors: list[dict[str, str]]


def _settings(organization: Organization) -> Settings:
    return Settings(
        training_enabled=organization.training_enabled,
        retention_days=organization.retention_days,
        training_retention_days=organization.training_retention_days,
        training_key_configured=keys.configured(),
        recommendation=organization.privacy_recommendation,
    )


async def _names(session: AsyncSession, model: Any, ids: set[Any]) -> dict[Any, str]:
    ids.discard(None)
    if not ids:
        return {}
    column = model.username if model is Member else model.name
    rows = await session.execute(select(model.id, column).where(model.id.in_(ids)))
    return {k: v for k, v in rows.tuples().all()}


@router.get("", response_model=Overview, summary="The Privacy page")
async def overview(
    actor: Annotated[Actor, require(Permission.PRIVACY_READ)], session: SessionDep
) -> Overview:
    org = actor.organization_id
    since = datetime.now(UTC) - timedelta(days=30)
    consent_row = (
        await session.execute(
            select(
                func.count(),
                func.count().filter(
                    EndUser.consent_training, EndUser.consent_withdrawn_at.is_(None)
                ),
            ).where(EndUser.organization_id == org, EndUser.last_seen_at >= since)
        )
    ).one()
    stored_row = (
        await session.execute(
            select(
                func.count(),
                func.count(func.distinct(TrainingSample.end_user_id)),
                func.min(TrainingSample.created_at),
            ).where(TrainingSample.organization_id == org)
        )
    ).one()
    by_status = dict(
        (
            await session.execute(
                select(DataRequest.status, func.count())
                .where(DataRequest.organization_id == org)
                .group_by(DataRequest.status)
            )
        )
        .tuples()
        .all()
    )
    runs = (
        await session.execute(
            select(TrainingRun, TrainingRunOrganization.samples)
            .join(TrainingRunOrganization, TrainingRunOrganization.run_id == TrainingRun.id)
            .where(TrainingRunOrganization.organization_id == org)
            .order_by(TrainingRun.recorded_at.desc())
            .limit(20)
        )
    ).all()
    active, consenting = int(consent_row[0]), int(consent_row[1])
    return Overview(
        settings=_settings(actor.organization),
        consent=Consent(
            consenting=consenting,
            active=active,
            share=round(consenting / active, 4) if active else None,
        ),
        stored=Stored(
            samples=int(stored_row[0]),
            customers=int(stored_row[1]),
            oldest=stored_row[2].isoformat() if stored_row[2] else None,
        ),
        requests={k: int(v) for k, v in by_status.items()},
        runs=[
            RunRow(
                id=str(run.id),
                recorded_at=run.recorded_at.isoformat(),
                samples_from_you=int(mine),
                samples=run.samples,
                model_versions=run.model_versions,
            )
            for run, mine in runs
        ],
        subprocessors=list(SUBPROCESSORS),
    )


class SettingsIn(BaseModel):
    model_config = {"extra": "forbid"}

    training_enabled: bool | None = None
    retention_days: int | None = Field(default=None, ge=7, le=3650)
    training_retention_days: int | None = Field(default=None, ge=1, le=3650)


@router.patch("/settings", response_model=Settings, summary="Training and retention")
async def update_settings(
    body: SettingsIn,
    request: Request,
    actor: Annotated[Actor, require(Permission.TRAINING_MANAGE)],
    session: SessionDep,
) -> Settings:
    require_step_up(actor)
    organization = await session.get(Organization, actor.organization_id)
    if organization is None:
        raise NotFound("No such organisation.")
    if body.training_enabled and not keys.configured():
        raise Conflict(
            "Training can't be switched on: the server has no TRAINING_KEY to seal training "
            "text with."
        )
    before = _settings(organization).model_dump(exclude={"training_key_configured"})
    for name, value in body.model_dump(exclude_none=True).items():
        setattr(organization, name, value)
    after = _settings(organization)
    record(
        session,
        organization_id=organization.id,
        member_id=actor.member.id,
        action="organization.privacy_updated",
        target_type="organization",
        target_id=organization.id,
        before=before,
        after=after.model_dump(exclude={"training_key_configured", "recommendation"}),
        ip=client_ip(request),
    )
    return after


class Recommendation(BaseModel):
    model_config = {"extra": "forbid"}

    training_enabled: bool
    retention_days: int = Field(ge=7, le=3650)
    training_retention_days: int = Field(ge=1, le=3650)


@router.post("/recommendation", response_model=Settings, summary="Recommend settings")
async def recommend(
    body: Recommendation,
    request: Request,
    actor: Annotated[Actor, require(Permission.TRAINING_RECOMMEND)],
    session: SessionDep,
) -> Settings:
    organization = await session.get(Organization, actor.organization_id)
    if organization is None:
        raise NotFound("No such organisation.")
    organization.privacy_recommendation = {
        **body.model_dump(),
        "by": actor.member.username,
        "at": datetime.now(UTC).isoformat(),
    }
    record(
        session,
        organization_id=organization.id,
        member_id=actor.member.id,
        action="organization.privacy_recommended",
        target_type="organization",
        target_id=organization.id,
        after=body.model_dump(),
        ip=client_ip(request),
    )
    return _settings(organization)


class DeleteAll(BaseModel):
    model_config = {"extra": "forbid"}

    # Typed by the Owner in the confirmation dialog.
    confirm: Literal["DELETE"]


@router.post("/training/delete-all", summary="Delete all training text now")
async def delete_all(
    # Validated, not read: the typed confirmation is the point.
    _body: DeleteAll,
    request: Request,
    actor: Annotated[Actor, require(Permission.TRAINING_MANAGE)],
    session: SessionDep,
) -> dict[str, int]:
    removed = await service.delete_all_training(session, actor.organization_id)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="training.deleted_all",
        target_type="organization",
        target_id=actor.organization_id,
        after=removed,
        ip=client_ip(request),
    )
    return removed


async def _rows(session: AsyncSession, requests: list[DataRequest]) -> list[RequestRow]:
    apps = await _names(session, Application, {r.application_id for r in requests})
    members = await _names(session, Member, {r.decided_by for r in requests})
    return [
        RequestRow(
            id=str(r.id),
            application=apps.get(r.application_id, ""),
            customer_id=r.customer_id,
            type=r.type,
            status=r.status,
            opened_by=r.opened_by,
            counts={k: int(v) for k, v in (r.counts or {}).items()},
            created_at=r.created_at.isoformat(),
            decided_at=r.decided_at.isoformat() if r.decided_at else None,
            decided_by=members.get(r.decided_by) if r.decided_by else None,
            reason=r.reason,
            completed_at=r.completed_at.isoformat() if r.completed_at else None,
            report_expires_at=r.report_expires_at.isoformat()
            if r.report_expires_at and r.status == "ready"
            else None,
        )
        for r in requests
    ]


@router.get("/requests", response_model=list[RequestRow], summary="Data requests")
async def list_requests(
    actor: Annotated[Actor, require(Permission.PRIVACY_READ)],
    session: SessionDep,
    status: Annotated[str | None, Query(max_length=16)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> list[RequestRow]:
    query = select(DataRequest).where(DataRequest.organization_id == actor.organization_id)
    if status:
        query = query.where(DataRequest.status == status)
    found = (
        (await session.execute(query.order_by(DataRequest.created_at.desc()).limit(limit)))
        .scalars()
        .all()
    )
    return await _rows(session, list(found))


class Decision(BaseModel):
    model_config = {"extra": "forbid"}

    reason: str = Field(max_length=40)


async def _pending(session: AsyncSession, actor: Actor, request_id: uuid.UUID) -> DataRequest:
    found = (
        await session.execute(
            select(DataRequest)
            .where(
                DataRequest.id == request_id,
                DataRequest.organization_id == actor.organization_id,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if found is None:
        raise NotFound("No such data request.")
    if found.status != "pending":
        raise Conflict("This request has already been decided.")
    return found


@router.post(
    "/requests/{request_id}/approve", response_model=RequestRow, summary="Approve a request"
)
async def approve(
    request_id: uuid.UUID,
    body: Decision,
    request: Request,
    actor: Annotated[Actor, require(Permission.DATA_REQUESTS_DECIDE)],
    session: SessionDep,
) -> RequestRow:
    if body.reason not in APPROVE_REASONS:
        raise BadRequest(f"Reason must be one of: {', '.join(APPROVE_REASONS)}.")
    found = await _pending(session, actor, request_id)
    if found.type == "erasure":
        require_step_up(actor)
    end_user = await session.get(EndUser, found.end_user_id) if found.end_user_id else None
    if end_user is None or end_user.organization_id != actor.organization_id:
        raise Conflict("This customer no longer exists.")
    found.decided_at = datetime.now(UTC)
    found.decided_by = actor.member.id
    found.reason = body.reason
    detail: dict[str, Any] = {"data_request_id": str(found.id), "type": found.type}
    if found.type == "access":
        await service.seal_report(session, found, end_user)
    elif found.type == "erasure":
        erasure = await service.erase(session, found, end_user, approved_by=actor.member.id)
        detail |= {"erasure_id": str(erasure.id), "counts": erasure.counts}
    # The internal id only, which the erasure has just made point at nothing.
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="data_request.approved",
        target_type="data_request",
        target_id=found.id,
        after={**detail, "reason": body.reason},
        ip=client_ip(request),
    )
    await session.flush()
    return (await _rows(session, [found]))[0]


@router.post("/requests/{request_id}/reject", response_model=RequestRow, summary="Reject")
async def reject(
    request_id: uuid.UUID,
    body: Decision,
    request: Request,
    actor: Annotated[Actor, require(Permission.DATA_REQUESTS_DECIDE)],
    session: SessionDep,
) -> RequestRow:
    if body.reason not in REJECT_REASONS:
        raise BadRequest(f"Reason must be one of: {', '.join(REJECT_REASONS)}.")
    found = await _pending(session, actor, request_id)
    now = datetime.now(UTC)
    found.status = "rejected"
    found.decided_at = found.completed_at = now
    found.decided_by = actor.member.id
    found.reason = body.reason
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="data_request.rejected",
        target_type="data_request",
        target_id=found.id,
        after={"type": found.type, "reason": body.reason},
        ip=client_ip(request),
    )
    await session.flush()
    return (await _rows(session, [found]))[0]


@router.get("/erasures", response_model=list[ErasureRow], summary="The erasure log")
async def erasures(
    actor: Annotated[Actor, require(Permission.PRIVACY_READ)],
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> list[ErasureRow]:
    found = list(
        (
            await session.execute(
                select(Erasure)
                .where(Erasure.organization_id == actor.organization_id)
                .order_by(Erasure.erased_at.desc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    apps = await _names(session, Application, {e.application_id for e in found})
    members = await _names(session, Member, {e.approved_by for e in found})
    return [
        ErasureRow(
            id=str(e.id),
            application=apps.get(e.application_id, ""),
            erased_at=e.erased_at.isoformat(),
            approved_by=members.get(e.approved_by) if e.approved_by else None,
            kinds=list(e.kinds),
            counts={k: int(v) for k, v in (e.counts or {}).items()},
            bundles=[{k: str(v) for k, v in b.items()} for b in (e.bundles or [])],
        )
        for e in found
    ]


class OpenIn(BaseModel):
    model_config = {"extra": "forbid"}

    type: Literal["access", "erasure"]


@customer_router.post(
    "/data-requests",
    response_model=RequestRow,
    status_code=201,
    summary="Open a data request for a customer",
)
async def open_for_customer(
    customer_id: uuid.UUID,
    body: OpenIn,
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.DATA_REQUESTS_OPEN)],
    session: SessionDep,
) -> RequestRow:
    customer = (
        await session.execute(
            select(EndUser).where(
                EndUser.id == customer_id,
                EndUser.organization_id == scope.application.organization_id,
                EndUser.application_id == scope.application.id,
            )
        )
    ).scalar_one_or_none()
    if customer is None:
        raise NotFound("No such customer.")
    if await service.pending_of(session, customer, body.type):
        raise Conflict(f"This customer already has an open {body.type} request.")
    opened_by = "support" if scope.actor.member.role == "support_agent" else "privacy"
    found = await service.open_request(
        session, customer, body.type, opened_by=opened_by, member_id=scope.actor.member.id
    )
    record(
        session,
        organization_id=customer.organization_id,
        member_id=scope.actor.member.id,
        action="data_request.opened",
        target_type="end_user",
        target_id=customer.id,
        after={"data_request_id": str(found.id), "type": body.type, "by": opened_by},
        ip=client_ip(request),
    )
    return (await _rows(session, [found]))[0]
