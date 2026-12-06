"""Webhook endpoints, their delivery log and resend: Owner, Admin and Developer
("API keys and webhooks"). The signing secret is shown once, at creation and at
rotation, and is otherwise only a hint."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import urlsplit, urlunsplit

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import outbound
from app.core.errors import BadRequest, Conflict, NotFound
from app.core.schema import one_of
from app.db.models import (
    WEBHOOK_EVENTS,
    Application,
    WebhookAttempt,
    WebhookDelivery,
    WebhookEndpoint,
    WebhookEvent,
)
from app.deps import SessionDep, client_ip
from app.modules.audit.events import record
from app.modules.identity.deps import Actor, require
from app.modules.identity.permissions import Permission
from app.modules.webhooks import service

router = APIRouter(prefix="/api/v1/webhooks", tags=["webhooks"])

MANAGE = require(Permission.KEYS_MANAGE)


Event = Annotated[str, Field(max_length=64, json_schema_extra=one_of(WEBHOOK_EVENTS))]


def _known_events(value: list[str]) -> list[str]:
    unknown = sorted(set(value) - set(WEBHOOK_EVENTS))
    if unknown:
        raise ValueError(f"unknown events: {', '.join(unknown)}")
    return sorted(set(value))


class EndpointIn(BaseModel):
    model_config = {"extra": "forbid"}

    url: str = Field(min_length=8, max_length=2048)
    events: list[Event] = Field(min_length=1, max_length=len(WEBHOOK_EVENTS))
    application_id: uuid.UUID | None = None
    description: str = Field(default="", max_length=200)

    @field_validator("events")
    @classmethod
    def _known(cls, value: list[str]) -> list[str]:
        return _known_events(value)


class EndpointPatch(BaseModel):
    model_config = {"extra": "forbid"}

    url: str | None = Field(default=None, min_length=8, max_length=2048)
    events: list[Event] | None = Field(default=None, min_length=1, max_length=len(WEBHOOK_EVENTS))
    description: str | None = Field(default=None, max_length=200)
    enabled: bool | None = None

    @field_validator("events")
    @classmethod
    def _known(cls, value: list[str] | None) -> list[str] | None:
        return None if value is None else _known_events(value)


class EndpointOut(BaseModel):
    id: str
    url: str
    description: str
    events: list[str]
    application_id: str | None
    secret_hint: str
    enabled: bool
    disabled_reason: str | None
    disabled_at: str | None
    created_at: str
    last_success_at: str | None
    failing_since: str | None
    delivered_7d: int
    failed_7d: int
    pending: int


class Created(EndpointOut):
    # Shown once.
    secret: str


class AttemptOut(BaseModel):
    attempt: int
    at: str
    status_code: int | None
    latency_ms: int
    error: str | None


class DeliveryOut(BaseModel):
    id: str
    event_id: str
    event_type: str
    test: bool
    state: str
    attempts: int
    next_attempt_at: str | None
    created_at: str
    finished_at: str | None
    resent: bool
    log: list[AttemptOut]


def _shown(url: str) -> str:
    """For the audit log, which more roles read than this page: no query string,
    where a company may have put a token."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


async def _stats(session: AsyncSession, endpoint_ids: list[uuid.UUID]) -> dict[uuid.UUID, Any]:
    if not endpoint_ids:
        return {}
    since = datetime.now(UTC) - timedelta(days=7)
    rows = await session.execute(
        select(
            WebhookDelivery.endpoint_id,
            func.count().filter(
                WebhookDelivery.state == "delivered", WebhookDelivery.created_at >= since
            ),
            func.count().filter(
                WebhookDelivery.state == "failed", WebhookDelivery.created_at >= since
            ),
            func.count().filter(WebhookDelivery.state == "pending"),
        )
        .where(WebhookDelivery.endpoint_id.in_(endpoint_ids))
        .group_by(WebhookDelivery.endpoint_id)
    )
    return {row[0]: row[1:] for row in rows.all()}


def _view(endpoint: WebhookEndpoint, stats: tuple[int, int, int] | None) -> dict[str, Any]:
    delivered, failed, pending = stats or (0, 0, 0)
    return {
        "id": str(endpoint.id),
        "url": endpoint.url,
        "description": endpoint.description,
        "events": list(endpoint.events),
        "application_id": str(endpoint.application_id) if endpoint.application_id else None,
        "secret_hint": endpoint.secret_hint,
        "enabled": endpoint.enabled,
        "disabled_reason": endpoint.disabled_reason,
        "disabled_at": _iso(endpoint.disabled_at),
        "created_at": endpoint.created_at.isoformat(),
        "last_success_at": _iso(endpoint.last_success_at),
        "failing_since": _iso(endpoint.failing_since),
        "delivered_7d": int(delivered),
        "failed_7d": int(failed),
        "pending": int(pending),
    }


async def _endpoint(session: AsyncSession, actor: Actor, endpoint_id: uuid.UUID) -> WebhookEndpoint:
    found = await session.get(WebhookEndpoint, endpoint_id)
    if found is None or found.organization_id != actor.organization_id:
        raise NotFound("No such webhook endpoint.")
    return found


async def _checked_url(url: str) -> str:
    try:
        await outbound.resolve(url)
    except outbound.Refused as refused:
        raise BadRequest(str(refused), param="url") from None
    return url.strip()


@router.get("", response_model=list[EndpointOut], summary="Webhook endpoints")
async def list_endpoints(
    actor: Annotated[Actor, MANAGE], session: SessionDep
) -> list[dict[str, Any]]:
    rows = list(
        (
            await session.execute(
                select(WebhookEndpoint)
                .where(WebhookEndpoint.organization_id == actor.organization_id)
                .order_by(WebhookEndpoint.created_at)
            )
        ).scalars()
    )
    stats = await _stats(session, [r.id for r in rows])
    return [_view(row, stats.get(row.id)) for row in rows]


@router.post("", response_model=Created, status_code=201, summary="Add a webhook endpoint")
async def create_endpoint(
    body: EndpointIn, request: Request, actor: Annotated[Actor, MANAGE], session: SessionDep
) -> dict[str, Any]:
    if body.application_id is not None:
        application = await session.get(Application, body.application_id)
        if application is None or application.organization_id != actor.organization_id:
            raise NotFound("No such application.", param="application_id")
    url = await _checked_url(body.url)
    endpoint_id = uuid.uuid4()
    secret = service.mint_secret()
    endpoint = WebhookEndpoint(
        id=endpoint_id,
        organization_id=actor.organization_id,
        application_id=body.application_id,
        url=url,
        description=body.description,
        events=body.events,
        secret_ciphertext=service.seal_secret(secret, endpoint_id),
        secret_hint=service.hint(secret),
        enabled=True,
        created_by=actor.member.id,
    )
    session.add(endpoint)
    await session.flush()
    await session.refresh(endpoint)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="webhook.created",
        target_type="webhook_endpoint",
        target_id=endpoint.id,
        after={
            "url": _shown(url),
            "events": body.events,
            "application_id": str(body.application_id or ""),
        },
        ip=client_ip(request),
    )
    return {**_view(endpoint, None), "secret": secret}


@router.patch("/{endpoint_id}", response_model=EndpointOut, summary="Change a webhook endpoint")
async def update_endpoint(
    endpoint_id: uuid.UUID,
    body: EndpointPatch,
    request: Request,
    actor: Annotated[Actor, MANAGE],
    session: SessionDep,
) -> dict[str, Any]:
    endpoint = await _endpoint(session, actor, endpoint_id)
    before = {
        "url": _shown(endpoint.url),
        "events": list(endpoint.events),
        "enabled": endpoint.enabled,
    }
    if body.url is not None:
        endpoint.url = await _checked_url(body.url)
    if body.events is not None:
        endpoint.events = body.events
    if body.description is not None:
        endpoint.description = body.description
    if body.enabled is not None and body.enabled != endpoint.enabled:
        endpoint.enabled = body.enabled
        if body.enabled:
            # A fresh start: the next day of failures is counted from now.
            endpoint.failing_since = None
            endpoint.disabled_reason = None
            endpoint.disabled_at = None
        else:
            endpoint.disabled_reason = "turned_off"
            endpoint.disabled_at = datetime.now(UTC)
    await session.flush()
    await session.refresh(endpoint)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="webhook.updated",
        target_type="webhook_endpoint",
        target_id=endpoint.id,
        before=before,
        after={
            "url": _shown(endpoint.url),
            "events": list(endpoint.events),
            "enabled": endpoint.enabled,
        },
        ip=client_ip(request),
    )
    stats = await _stats(session, [endpoint.id])
    return _view(endpoint, stats.get(endpoint.id))


@router.post("/{endpoint_id}/rotate-secret", response_model=Created, summary="New signing secret")
async def rotate_secret(
    endpoint_id: uuid.UUID, request: Request, actor: Annotated[Actor, MANAGE], session: SessionDep
) -> dict[str, Any]:
    endpoint = await _endpoint(session, actor, endpoint_id)
    secret = service.mint_secret()
    endpoint.secret_ciphertext = service.seal_secret(secret, endpoint.id)
    endpoint.secret_hint = service.hint(secret)
    await session.flush()
    await session.refresh(endpoint)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="webhook.secret_rotated",
        target_type="webhook_endpoint",
        target_id=endpoint.id,
        ip=client_ip(request),
    )
    stats = await _stats(session, [endpoint.id])
    return {**_view(endpoint, stats.get(endpoint.id)), "secret": secret}


@router.delete("/{endpoint_id}", status_code=204, summary="Remove a webhook endpoint")
async def delete_endpoint(
    endpoint_id: uuid.UUID, request: Request, actor: Annotated[Actor, MANAGE], session: SessionDep
) -> None:
    endpoint = await _endpoint(session, actor, endpoint_id)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="webhook.deleted",
        target_type="webhook_endpoint",
        target_id=endpoint.id,
        before={"url": _shown(endpoint.url), "events": list(endpoint.events)},
        ip=client_ip(request),
    )
    await session.delete(endpoint)


@router.get("/{endpoint_id}/deliveries", response_model=list[DeliveryOut], summary="Delivery log")
async def deliveries(
    endpoint_id: uuid.UUID,
    actor: Annotated[Actor, MANAGE],
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[DeliveryOut]:
    endpoint = await _endpoint(session, actor, endpoint_id)
    rows = (
        await session.execute(
            select(WebhookDelivery, WebhookEvent.type, WebhookEvent.is_test)
            .join(WebhookEvent, WebhookEvent.id == WebhookDelivery.event_id)
            .where(WebhookDelivery.endpoint_id == endpoint.id)
            .order_by(WebhookDelivery.created_at.desc())
            .limit(limit)
        )
    ).all()
    ids = [delivery.id for delivery, _, _ in rows]
    attempts: dict[uuid.UUID, list[AttemptOut]] = {}
    if ids:
        for attempt in (
            await session.execute(
                select(WebhookAttempt)
                .where(WebhookAttempt.delivery_id.in_(ids))
                .order_by(WebhookAttempt.attempt)
            )
        ).scalars():
            attempts.setdefault(attempt.delivery_id, []).append(
                AttemptOut(
                    attempt=attempt.attempt,
                    at=attempt.at.isoformat(),
                    status_code=attempt.status_code,
                    latency_ms=attempt.latency_ms,
                    error=attempt.error,
                )
            )
    return [
        DeliveryOut(
            id=str(delivery.id),
            event_id=str(delivery.event_id),
            event_type=kind,
            test=is_test,
            state=delivery.state,
            attempts=delivery.attempts,
            next_attempt_at=_iso(delivery.next_attempt_at),
            created_at=delivery.created_at.isoformat(),
            finished_at=_iso(delivery.finished_at),
            resent=delivery.resent_by is not None,
            log=attempts.get(delivery.id, []),
        )
        for delivery, kind, is_test in rows
    ]


@router.post(
    "/{endpoint_id}/deliveries/{delivery_id}/resend",
    status_code=202,
    summary="Send an event again, under the same event id",
)
async def resend(
    endpoint_id: uuid.UUID,
    delivery_id: uuid.UUID,
    request: Request,
    actor: Annotated[Actor, MANAGE],
    session: SessionDep,
) -> dict[str, str]:
    endpoint = await _endpoint(session, actor, endpoint_id)
    if not endpoint.enabled:
        raise Conflict("Turn the endpoint back on before resending to it.")
    original = await session.get(WebhookDelivery, delivery_id)
    if original is None or original.endpoint_id != endpoint.id:
        raise NotFound("No such delivery.")
    if original.state == "pending":
        raise Conflict("This delivery is still being retried.")
    again = WebhookDelivery(
        organization_id=actor.organization_id,
        event_id=original.event_id,
        endpoint_id=endpoint.id,
        state="pending",
        attempts=0,
        next_attempt_at=datetime.now(UTC),
        resent_by=actor.member.id,
    )
    session.add(again)
    await session.flush()
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="webhook.resent",
        target_type="webhook_endpoint",
        target_id=endpoint.id,
        after={"event_id": str(original.event_id), "delivery_id": str(again.id)},
        ip=client_ip(request),
    )
    return {"delivery_id": str(again.id)}
