"""Signed events to a company's backend.

An event is written in the transaction of whatever caused it (the worker's
ledger batch, a reviewer's decision, an approved data request, an incident),
with one delivery row per endpoint that wants it. The worker sends them; the
gateway never does. A payload carries ids, codes and names only: never message
text, scores, detector internals or savings.

Signature: HMAC-SHA256 over "{timestamp}.{body}" with the endpoint's secret, in
`X-Sentrara-Signature: v1=<hex>`, the timestamp in `X-Sentrara-Timestamp`.
A receiver recomputes it, compares in constant time, and refuses a timestamp
more than five minutes old, so a captured request cannot be replayed later.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import and_, any_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.crypto import Vault, open_value, seal_value
from app.core.logging import get_logger
from app.db.models import (
    WEBHOOK_EVENTS,
    Application,
    CustomerUsage,
    EndUser,
    Policy,
    WebhookDelivery,
    WebhookEndpoint,
    WebhookEvent,
)
from app.modules.customers.service import base_allowance, month_of, next_month, top_ups

logger = get_logger(__name__)

SIGNATURE_HEADER = "X-Sentrara-Signature"
TIMESTAMP_HEADER = "X-Sentrara-Timestamp"
EVENT_HEADER = "X-Sentrara-Event"
ID_HEADER = "X-Sentrara-Event-Id"
REPLAY_WINDOW_S = 300
WARN_AT = 0.8

# The finding family behind a block, as the plain code a receiver gets. Checked in
# this order: the most serious family present names the reason.
REASONS: tuple[tuple[str, str], ...] = (
    ("secret", "credential"),
    ("injection", "prompt_injection"),
    ("pii", "personal_data"),
    ("toxicity", "abusive_language"),
    ("evasion", "disguised_text"),
    ("topic", "off_topic"),
    ("volume", "unusual_size"),
    ("partially_checked", "not_fully_checked"),
)


def mint_secret() -> str:
    return "whsec_" + secrets.token_urlsafe(32)


def hint(secret: str) -> str:
    return f"{secret[:6]}…{secret[-4:]}"


def seal_secret(secret: str, endpoint_id: uuid.UUID) -> str:
    return seal_value(
        secret.encode(),
        vault=Vault.WEBHOOK_SECRET,
        key_hex=get_settings().credential_key,
        bound_to=f"webhook:{endpoint_id}",
    )


def open_secret(endpoint: WebhookEndpoint) -> str | None:
    opened = open_value(
        endpoint.secret_ciphertext,
        vault=Vault.WEBHOOK_SECRET,
        key_hex=get_settings().credential_key,
        bound_to=f"webhook:{endpoint.id}",
    )
    return opened.decode() if opened is not None else None


def signature(secret: str, timestamp: int, body: bytes) -> str:
    return hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()


def verify(secret: str, timestamp: str, body: bytes, header: str, *, now: float) -> bool:
    """The receiver's check, as the Connect page documents it."""
    try:
        sent = int(timestamp)
    except ValueError:
        return False
    if abs(now - sent) > REPLAY_WINDOW_S:
        return False
    expected = signature(secret, sent, body)
    given = header.removeprefix("v1=")
    return hmac.compare_digest(expected, given)


def headers(secret: str, event: WebhookEvent, body: bytes, *, now: float) -> dict[str, str]:
    timestamp = int(now)
    return {
        SIGNATURE_HEADER: f"v1={signature(secret, timestamp, body)}",
        TIMESTAMP_HEADER: str(timestamp),
        EVENT_HEADER: event.type,
        ID_HEADER: str(event.id),
    }


async def _wanting(
    session: AsyncSession, organization_id: uuid.UUID, application_id: uuid.UUID | None, kind: str
) -> list[WebhookEndpoint]:
    scope = [
        WebhookEndpoint.organization_id == organization_id,
        WebhookEndpoint.enabled.is_(True),
        any_(WebhookEndpoint.events) == kind,
    ]
    scope.append(
        or_(
            WebhookEndpoint.application_id.is_(None),
            WebhookEndpoint.application_id == application_id,
        )
        if application_id is not None
        else WebhookEndpoint.application_id.is_(None)
    )
    return list((await session.execute(select(WebhookEndpoint).where(*scope))).scalars())


async def enqueue(
    session: AsyncSession,
    *,
    organization_id: uuid.UUID,
    kind: str,
    data: dict[str, Any],
    application_id: uuid.UUID | None = None,
    is_test: bool = False,
    at: datetime | None = None,
) -> WebhookEvent | None:
    """Write the event and a delivery per endpoint that wants it, in the caller's
    transaction. Nothing is written when no endpoint wants it."""
    if kind not in WEBHOOK_EVENTS:
        raise ValueError(f"unknown webhook event {kind}")
    endpoints = await _wanting(session, organization_id, application_id, kind)
    if not endpoints:
        return None
    event_id = uuid.uuid4()
    created = at or datetime.now(UTC)
    event = WebhookEvent(
        id=event_id,
        organization_id=organization_id,
        application_id=application_id,
        type=kind,
        is_test=is_test,
        customer_id=data.get("customer_id"),
        payload={
            "id": str(event_id),
            "type": kind,
            "created_at": created.isoformat(),
            "test": is_test,
            "organization_id": str(organization_id),
            "application_id": str(application_id) if application_id else None,
            "data": data,
        },
        created_at=created,
    )
    session.add(event)
    await session.flush()
    now = datetime.now(UTC)
    session.add_all(
        WebhookDelivery(
            organization_id=organization_id,
            event_id=event_id,
            endpoint_id=endpoint.id,
            state="pending",
            attempts=0,
            next_attempt_at=now,
        )
        for endpoint in endpoints
    )
    return event


def reason_code(signals: dict[str, Any]) -> str:
    if signals.get("capacity_only"):
        # Refused because the message could not be checked, whatever else it held.
        return "not_fully_checked"
    families = {kind.split(".", 1)[0] for kind in (signals.get("findings") or {})}
    if signals.get("partially_checked"):
        families.add("partially_checked")
    return next((code for family, code in REASONS if family in families), "policy_blocked")


async def _subscribed(session: AsyncSession, organization_id: uuid.UUID) -> set[str]:
    rows = (
        await session.execute(
            select(WebhookEndpoint.events).where(
                WebhookEndpoint.organization_id == organization_id,
                WebhookEndpoint.enabled.is_(True),
            )
        )
    ).scalars()
    return {kind for events in rows for kind in events}


async def from_records(
    session: AsyncSession, payloads: list[dict[str, Any]], *, accepted: set[uuid.UUID]
) -> int:
    """The worker's events for a batch it has just chained: blocked calls,
    suspensions a policy set, and customers crossing 80% of their allowance.
    In a savepoint: an event is never worth a ledger batch."""
    if not payloads:
        return 0
    organization_id = uuid.UUID(str(payloads[0]["organization_id"]))
    wanted = await _subscribed(session, organization_id)
    if not wanted:
        return 0
    written = 0
    try:
        async with session.begin_nested():
            rows = [p for p in payloads if uuid.UUID(str(p["call_id"])) in accepted]
            names = await _policy_names(session, rows)
            for payload in rows:
                application_id = uuid.UUID(str(payload["application_id"]))
                is_test = bool(payload.get("is_test"))
                at = datetime.fromisoformat(str(payload["created_at"]))
                signals = payload.get("signals") or {}
                rule = names.get(str(payload.get("policy_id")))
                if payload.get("outcome") == "blocked" and "call.blocked" in wanted:
                    written += bool(
                        await enqueue(
                            session,
                            organization_id=organization_id,
                            application_id=application_id,
                            kind="call.blocked",
                            is_test=is_test,
                            at=at,
                            data={
                                "call_id": str(payload["call_id"]),
                                "customer_id": payload.get("customer_id"),
                                "outcome": "blocked",
                                "reason_code": reason_code(signals),
                                "rule": rule,
                            },
                        )
                    )
                suspension = signals.get("suspension")
                if (
                    suspension
                    and payload.get("error_code") == "suspended_by_policy"
                    and payload.get("status") == "blocked"
                    and "customer.suspended" in wanted
                ):
                    written += bool(
                        await enqueue(
                            session,
                            organization_id=organization_id,
                            application_id=application_id,
                            kind="customer.suspended",
                            is_test=is_test,
                            at=at,
                            data={
                                "customer_id": payload.get("customer_id"),
                                "call_id": str(payload["call_id"]),
                                "until": suspension.get("until"),
                                "reason_code": "policy",
                                "rule": suspension.get("policy"),
                            },
                        )
                    )
            if "customer.allowance_warning" in wanted:
                written += await _allowance_warnings(session, organization_id, rows)
    except Exception:
        logger.exception("could not write webhook events", extra={"records": len(payloads)})
        return 0
    return written


async def _policy_names(session: AsyncSession, payloads: list[dict[str, Any]]) -> dict[str, str]:
    ids = {
        uuid.UUID(str(p["policy_id"]))
        for p in payloads
        if p.get("policy_id") and p.get("outcome") == "blocked"
    }
    if not ids:
        return {}
    rows = await session.execute(select(Policy.id, Policy.display_name).where(Policy.id.in_(ids)))
    return {str(i): name for i, name in rows.all()}


async def _allowance_warnings(
    session: AsyncSession, organization_id: uuid.UUID, payloads: list[dict[str, Any]]
) -> int:
    """A customer whose written usage crossed 80% of their allowance with this batch."""
    added: dict[tuple[uuid.UUID, date, bool], int] = {}
    for p in payloads:
        if not p.get("end_user_id") or p.get("status") in ("blocked", "refused"):
            continue
        at = datetime.fromisoformat(str(p["created_at"]))
        key = (uuid.UUID(str(p["end_user_id"])), month_of(at), bool(p.get("is_test")))
        added[key] = (
            added.get(key, 0) + int(p.get("tokens_in") or 0) + int(p.get("tokens_out") or 0)
        )
    written = 0
    for (end_user_id, month, is_test), tokens in added.items():
        found = (
            await session.execute(
                select(EndUser, Application, CustomerUsage)
                .join(Application, Application.id == EndUser.application_id)
                .join(
                    CustomerUsage,
                    and_(
                        CustomerUsage.end_user_id == EndUser.id,
                        CustomerUsage.month == month,
                        CustomerUsage.is_test.is_(is_test),
                    ),
                )
                .where(EndUser.id == end_user_id, EndUser.organization_id == organization_id)
            )
        ).first()
        if found is None or tokens <= 0:
            continue
        customer, application, usage = found
        base = base_allowance(application, customer)
        if not base:
            continue
        limit = base + await top_ups(session, customer, month)
        after = int(usage.tokens_in + usage.tokens_out)
        if after - tokens < WARN_AT * limit <= after:
            written += bool(
                await enqueue(
                    session,
                    organization_id=organization_id,
                    application_id=application.id,
                    kind="customer.allowance_warning",
                    is_test=is_test,
                    data={
                        "customer_id": customer.external_id,
                        "used_percent": min(100, int(after * 100 / limit)),
                        "resets_on": next_month(month).isoformat(),
                    },
                )
            )
    return written
