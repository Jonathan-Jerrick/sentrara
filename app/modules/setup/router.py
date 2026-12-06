"""The setup checklist (Owner, Admin): create an application, connect a provider,
send a test call, put a first policy in shadow, invite the team. Each step is
read from what exists, never from a stored tick, so it cannot say done when it
is not; it folds away once every step is."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import httpx
from fastapi import APIRouter, Request
from sqlalchemy import func, select

from app.db.models import (
    ApiKey,
    Application,
    CallRecord,
    Invite,
    Member,
    Policy,
    ProviderConnection,
)
from app.db.session import session_scope
from app.deps import SessionDep, client_ip
from app.modules.audit.events import record
from app.modules.identity.applications import _mint
from app.modules.identity.deps import Actor, Scoped, application_scope, require
from app.modules.identity.permissions import Permission

router = APIRouter(prefix="/api/v1/setup", tags=["setup"])
test_call_router = APIRouter(prefix="/api/v1/applications/{application_id}", tags=["setup"])

# A policy that has left draft: it records what it would do, at least.
PAST_DRAFT = ("shadow", "awaiting_approval", "enforce")


async def _exists(session: SessionDep, statement: Any) -> bool:
    return bool((await session.execute(select(func.count()).select_from(statement))).scalar_one())


@router.get("", summary="The setup checklist, read from real state")
async def checklist(
    actor: Annotated[Actor, require(Permission.APPLICATIONS_WRITE)], session: SessionDep
) -> dict[str, Any]:
    org = actor.organization_id
    first = (
        await session.execute(
            select(Application.id)
            .where(Application.organization_id == org)
            .order_by(Application.created_at)
            .limit(1)
        )
    ).scalar_one_or_none()
    steps = [
        {
            "key": "application",
            "done": first is not None,
            "label": "Create an application",
        },
        {
            "key": "provider",
            "done": await _exists(
                session,
                select(ProviderConnection.id)
                .where(ProviderConnection.organization_id == org)
                .subquery(),
            ),
            "label": "Connect a provider",
        },
        {
            "key": "test_call",
            "done": await _exists(
                session,
                select(CallRecord.call_id)
                .where(CallRecord.organization_id == org, CallRecord.is_test.is_(True))
                .limit(1)
                .subquery(),
            ),
            "label": "Send a test call",
        },
        {
            "key": "policy",
            "done": await _exists(
                session,
                select(Policy.id)
                .where(Policy.organization_id == org, Policy.mode.in_(PAST_DRAFT))
                .subquery(),
            ),
            "label": "Put a first policy in shadow",
        },
        {
            "key": "team",
            "done": await _exists(
                session,
                select(Member.id)
                .where(
                    Member.organization_id == org,
                    Member.status == "active",
                    Member.id != actor.member.id,
                )
                .subquery(),
            )
            or await _exists(
                session, select(Invite.id).where(Invite.organization_id == org).subquery()
            ),
            "label": "Invite the team",
        },
    ]
    return {
        "steps": steps,
        "done": all(step["done"] for step in steps),
        "first_application_id": str(first) if first else None,
    }


@test_call_router.post("/test-call", summary="Send one test call through the mock provider")
async def test_call(
    request: Request,
    scope: Annotated[Scoped, application_scope(Permission.APPLICATIONS_WRITE)],
) -> dict[str, Any]:
    """Through the real gateway path, with a test key that lives for this call
    only: minted, used, revoked. Test keys never reach a real provider."""
    application = scope.application
    async with session_scope() as own:
        row, token = await _mint(
            own,
            application,
            name="Setup checklist test call",
            mode="test",
            expires_at=datetime.now(UTC) + timedelta(minutes=5),
            ip_allowlist=[],
        )
        key_id = row.id
    model = (application.allowed_models or ["demo"])[0]
    answered: httpx.Response | None = None
    try:
        transport = httpx.ASGITransport(app=request.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://setup") as http:
            answered = await http.post(
                "/v1/chat/completions",
                headers={
                    "authorization": f"Bearer {token}",
                    "x-sentrara-user": "setup-checklist",
                },
                json={
                    "model": model,
                    "messages": [{"role": "user", "content": "Hello from the setup checklist."}],
                },
            )
    finally:
        async with session_scope() as own:
            key = await own.get(ApiKey, key_id)
            if key is not None:
                key.revoked_at = datetime.now(UTC)
            record(
                own,
                organization_id=application.organization_id,
                member_id=scope.actor.member.id,
                action="setup.test_call",
                target_type="application",
                target_id=application.id,
                after={
                    "key_id": str(key_id),
                    "status": answered.status_code if answered is not None else None,
                },
                ip=client_ip(request),
            )
    return {
        "status": answered.status_code,
        "call_id": answered.headers.get("x-sentrara-call-id"),
        "outcome": answered.headers.get("x-sentrara-outcome"),
        "key_id": str(key_id),
    }
