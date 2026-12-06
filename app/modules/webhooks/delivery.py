"""The worker's sender: due deliveries, one POST each, retried with backoff for
about a day, then failed. An endpoint that has failed every attempt for that
long is switched off, with an incident, rather than retried forever."""

from __future__ import annotations

import asyncio
import random
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import orjson
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import outbound
from app.core.logging import get_logger
from app.db.models import WebhookAttempt, WebhookDelivery, WebhookEndpoint, WebhookEvent
from app.db.session import session_scope
from app.modules.alerts.incidents import open_incident
from app.modules.audit.events import record
from app.modules.webhooks import service

logger = get_logger(__name__)

# Seconds to wait after each failed attempt: 30 s, 2 min, 10 min, 1 h, 3 h, 6 h,
# 12 h. The eighth failure, about 22 hours after the first, ends the delivery.
BACKOFF_S = (30, 120, 600, 3600, 10_800, 21_600, 43_200)
MAX_ATTEMPTS = len(BACKOFF_S) + 1
# How long a claimed delivery is hidden from other workers while it is sent.
LEASE_S = 60
BATCH = 20


@dataclass(frozen=True, slots=True)
class Claimed:
    delivery_id: uuid.UUID
    url: str
    secret: str | None
    event: WebhookEvent
    body: bytes


def backoff(attempts: int) -> timedelta:
    base = BACKOFF_S[min(attempts, len(BACKOFF_S)) - 1]
    # A little jitter, so endpoints that failed together do not retry together.
    return timedelta(seconds=base * random.uniform(0.9, 1.1))


async def claim(now: datetime) -> list[Claimed]:
    async with session_scope() as session:
        rows = (
            await session.execute(
                select(WebhookDelivery, WebhookEndpoint, WebhookEvent)
                .join(WebhookEndpoint, WebhookEndpoint.id == WebhookDelivery.endpoint_id)
                .join(WebhookEvent, WebhookEvent.id == WebhookDelivery.event_id)
                .where(
                    WebhookDelivery.state == "pending",
                    WebhookDelivery.next_attempt_at <= now,
                    WebhookEndpoint.enabled.is_(True),
                )
                .order_by(WebhookDelivery.next_attempt_at)
                .limit(BATCH)
                .with_for_update(of=WebhookDelivery, skip_locked=True)
            )
        ).all()
        claimed: list[Claimed] = []
        for delivery, endpoint, event in rows:
            delivery.next_attempt_at = now + timedelta(seconds=LEASE_S)
            claimed.append(
                Claimed(
                    delivery_id=delivery.id,
                    url=endpoint.url,
                    secret=service.open_secret(endpoint),
                    event=event,
                    body=orjson.dumps(event.payload),
                )
            )
        # Written before the rows are let go, or the lease is never saved and a
        # second worker sends the same delivery.
        await session.flush()
        session.expunge_all()
    return claimed


async def send(item: Claimed) -> outbound.Sent:
    if item.secret is None:
        # Sealed under a credential key this server no longer has.
        return outbound.Sent(None, 0, "secret_unreadable")
    headers = service.headers(item.secret, item.event, item.body, now=time.time())
    return await outbound.post(item.url, item.body, headers)


async def settle(delivery_id: uuid.UUID, sent: outbound.Sent, now: datetime) -> None:
    async with session_scope() as session:
        delivery = await session.get(WebhookDelivery, delivery_id, with_for_update=True)
        if delivery is None or delivery.state != "pending":
            return
        endpoint = await session.get(WebhookEndpoint, delivery.endpoint_id, with_for_update=True)
        if endpoint is None:
            return
        delivery.attempts += 1
        session.add(
            WebhookAttempt(
                organization_id=delivery.organization_id,
                delivery_id=delivery.id,
                attempt=delivery.attempts,
                at=now,
                status_code=sent.status,
                latency_ms=sent.latency_ms,
                error=sent.error,
            )
        )
        delivery.last_status = sent.status
        delivery.last_error = sent.error
        if sent.ok:
            delivery.state = "delivered"
            delivery.finished_at = now
            delivery.next_attempt_at = None
            endpoint.last_success_at = now
            endpoint.failing_since = None
            return
        endpoint.failing_since = endpoint.failing_since or now
        if delivery.attempts < MAX_ATTEMPTS:
            delivery.next_attempt_at = now + backoff(delivery.attempts)
            return
        delivery.state = "failed"
        delivery.finished_at = now
        delivery.next_attempt_at = None
        # Nothing has got through since this delivery started: a day of failures.
        quiet = endpoint.last_success_at is None or endpoint.last_success_at < delivery.created_at
        if quiet and endpoint.enabled:
            await disable(session, endpoint, now)


async def disable(session: AsyncSession, endpoint: WebhookEndpoint, now: datetime) -> None:
    endpoint.enabled = False
    endpoint.disabled_reason = "failing_for_a_day"
    endpoint.disabled_at = now
    await session.execute(
        update(WebhookDelivery)
        .where(WebhookDelivery.endpoint_id == endpoint.id, WebhookDelivery.state == "pending")
        .values(
            state="failed", last_error="endpoint_disabled", finished_at=now, next_attempt_at=None
        )
    )
    record(
        session,
        organization_id=endpoint.organization_id,
        member_id=None,
        action="webhook.disabled",
        target_type="webhook_endpoint",
        target_id=endpoint.id,
        before={"enabled": True},
        after={"enabled": False, "reason": "failing_for_a_day"},
    )
    await open_incident(
        session,
        organization_id=endpoint.organization_id,
        application_id=endpoint.application_id,
        kind="system",
        title="Webhook endpoint switched off after a day of failed deliveries",
        detail={
            "metric": "webhook_failures",
            "endpoint_id": str(endpoint.id),
            "host": urlsplit(endpoint.url).hostname,
        },
    )
    logger.warning("webhook endpoint disabled", extra={"endpoint_id": str(endpoint.id)})


async def run_once(now: datetime | None = None) -> int:
    """Send what is due. Returns how many attempts were made."""
    now = now or datetime.now(UTC)
    claimed = await claim(now)
    if not claimed:
        return 0
    results = await asyncio.gather(*(send(item) for item in claimed))
    for item, sent in zip(claimed, results, strict=True):
        try:
            await settle(item.delivery_id, sent, now)
        except Exception:
            logger.exception(
                "could not record a webhook attempt", extra={"delivery_id": str(item.delivery_id)}
            )
    return len(claimed)
