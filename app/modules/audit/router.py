"""Reading the audit log, filtering it, and verifying its chain."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import func, select

from app.db.models import AuditEvent, Member
from app.deps import SessionDep
from app.modules.audit import chain
from app.modules.identity.deps import Actor, require
from app.modules.identity.permissions import Permission

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])


class EventOut(BaseModel):
    id: str
    at: str
    member: str | None
    member_id: str | None
    action: str
    target_type: str
    target_id: str | None
    before: dict[str, Any] | None
    after: dict[str, Any] | None
    ip: str
    # Null until the worker has chained it, usually within a few seconds.
    seq: int | None


class EventPage(BaseModel):
    items: list[EventOut]
    total: int
    limit: int
    offset: int


class Facets(BaseModel):
    actions: list[str]
    target_types: list[str]
    members: list[dict[str, str]]


@router.get("", response_model=EventPage, summary="Staff actions")
async def list_events(
    actor: Annotated[Actor, require(Permission.AUDIT_READ)],
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
    action: Annotated[str | None, Query(max_length=64)] = None,
    member_id: uuid.UUID | None = None,
    target_type: Annotated[str | None, Query(max_length=32)] = None,
    target_id: Annotated[str | None, Query(max_length=64)] = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> EventPage:
    scope: list[Any] = [AuditEvent.organization_id == actor.organization_id]
    if action:
        # "policy." lists every policy action; a full name matches one.
        scope.append(
            AuditEvent.action.startswith(action, autoescape=True)
            if action.endswith(".")
            else AuditEvent.action == action
        )
    if member_id is not None:
        scope.append(AuditEvent.member_id == member_id)
    if target_type:
        scope.append(AuditEvent.target_type == target_type)
    if target_id:
        scope.append(AuditEvent.target_id == target_id)
    if since is not None:
        scope.append(AuditEvent.at >= since)
    if until is not None:
        scope.append(AuditEvent.at < until)

    total = (
        await session.execute(select(func.count()).select_from(AuditEvent).where(*scope))
    ).scalar_one()
    rows = (
        await session.execute(
            select(AuditEvent, Member.username)
            .outerjoin(Member, Member.id == AuditEvent.member_id)
            .where(*scope)
            .order_by(AuditEvent.at.desc(), AuditEvent.ingest.desc())
            .limit(limit)
            .offset(offset)
        )
    ).all()

    return EventPage(
        items=[
            EventOut(
                id=str(event.id),
                at=event.at.isoformat(),
                member=username,
                member_id=str(event.member_id) if event.member_id else None,
                action=event.action,
                target_type=event.target_type,
                target_id=event.target_id,
                before=chain.resolve(event.before, event.subjects),
                after=chain.resolve(event.after, event.subjects),
                ip=event.ip,
                seq=event.seq,
            )
            for event, username in rows
        ],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/facets", response_model=Facets, summary="What the filters can choose from")
async def facets(
    actor: Annotated[Actor, require(Permission.AUDIT_READ)], session: SessionDep
) -> Facets:
    mine = AuditEvent.organization_id == actor.organization_id
    actions = (
        await session.execute(
            select(AuditEvent.action)
            .where(mine)
            .group_by(AuditEvent.action)
            .order_by(AuditEvent.action)
        )
    ).scalars()
    targets = (
        await session.execute(
            select(AuditEvent.target_type)
            .where(mine)
            .group_by(AuditEvent.target_type)
            .order_by(AuditEvent.target_type)
        )
    ).scalars()
    members = (
        await session.execute(
            select(Member.id, Member.username)
            .where(Member.organization_id == actor.organization_id)
            .order_by(Member.username)
        )
    ).all()
    return Facets(
        actions=list(actions),
        target_types=list(targets),
        members=[{"id": str(i), "username": u} for i, u in members],
    )


@router.get("/verify", summary="Verify the audit log's hash chain")
async def verify_audit(
    actor: Annotated[Actor, require(Permission.AUDIT_READ)],
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=20000)] = 5000,
) -> dict[str, Any]:
    return await chain.verify(session, actor.organization_id, limit=limit)
