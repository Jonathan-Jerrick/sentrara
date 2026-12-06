"""Who is signed in, what they may do, and which application they mean.

A person is identified by a session cookie; a program calling the gateway by an
API key, in ``modules.gateway.deps``. Both end at an organisation id, and that
id comes from the verified session or key, never from a header, body or query
parameter. An organisation id the caller supplies is a request to read someone
else's data.

Every console route asks for a permission through `require`, so a route cannot
exist without saying who may call it.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import Depends, Path, Request
from sqlalchemy import select

from app.core.config import Settings, get_settings
from app.core.crypto import hash_token
from app.core.errors import (
    EnrolmentRequired,
    Forbidden,
    NotFound,
    StepUpRequired,
    Unauthenticated,
)
from app.core.logging import account_var, get_logger
from app.db.models import Application, Member, MemberApplication, MemberSession, Organization
from app.db.session import session_scope
from app.deps import SessionDep, client_ip
from app.modules.audit.events import record
from app.modules.identity.permissions import (
    Permission,
    allows,
    assigned_only,
    needs_totp,
    short_idle,
)

logger = get_logger(__name__)

SESSION_COOKIE = "sentrara_session"

# Touching `last_seen_at` on every request would turn every read into a write;
# a minute keeps the idle limit accurate to within one.
_SEEN_RESOLUTION = timedelta(minutes=1)


def session_cookie() -> str:
    return get_settings().cookie_name(SESSION_COOKIE)


def idle_limit(role: str, settings: Settings) -> timedelta:
    seconds = settings.session_idle_privileged_s if short_idle(role) else settings.session_idle_s
    return timedelta(seconds=seconds)


@dataclass(slots=True)
class Actor:
    """A signed-in member, their organisation, and the session they came in on."""

    member: Member
    organization: Organization
    session: MemberSession

    @property
    def organization_id(self) -> uuid.UUID:
        return self.organization.id

    @property
    def unenrolled(self) -> bool:
        return enrolment_due(self.member)


def enrolment_due(member: Member) -> bool:
    """Two-factor is required and not on: by role, or because it was reset."""
    return (needs_totp(member.role) or member.totp_enforced) and not member.totp_enabled


async def _expire(row: MemberSession, why: str, request: Request) -> None:
    """Revoked in its own transaction: the request's rolls back with the refusal."""
    async with session_scope() as own:
        live = await own.get(MemberSession, row.id)
        if live is None or live.revoked_at is not None:
            return
        live.revoked_at = datetime.now(UTC)
        record(
            own,
            organization_id=row.organization_id,
            member_id=row.member_id,
            action="session.expired",
            target_type="session",
            target_id=row.id,
            after={"reason": why},
            ip=client_ip(request),
        )


async def get_actor(request: Request, session: SessionDep) -> Actor:
    raw = request.cookies.get(session_cookie())
    if not raw:
        raise Unauthenticated("Not signed in.")

    row = (
        await session.execute(
            select(MemberSession).where(
                MemberSession.token_hash == hash_token(raw),
                MemberSession.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()

    now = datetime.now(UTC)
    if row is None:
        raise Unauthenticated("Your session has expired. Sign in again.")
    if row.expires_at <= now:
        await _expire(row, "absolute", request)
        raise Unauthenticated("Your session has expired. Sign in again.")

    member = await session.get(Member, row.member_id)
    organization = await session.get(Organization, row.organization_id)
    if member is None or organization is None or member.status != "active":
        raise Unauthenticated("Your session has expired. Sign in again.")

    if now - row.last_seen_at > idle_limit(member.role, get_settings()):
        await _expire(row, "idle", request)
        raise Unauthenticated("Your session ended after a period without use. Sign in again.")

    if now - row.last_seen_at > _SEEN_RESOLUTION:
        row.last_seen_at = now

    account_var.set(organization.slug)
    request.state.account = organization.slug
    return Actor(member=member, organization=organization, session=row)


def require(permission: Permission, *, allow_unenrolled: bool = False) -> Any:
    """A dependency that admits a member whose role grants `permission`.

    Every member is refused everything until two-factor is on; only the routes
    that set it up, plus who-am-I and sign-out, pass `allow_unenrolled`.
    """

    async def dependency(actor: Annotated[Actor, Depends(get_actor)]) -> Actor:
        if actor.unenrolled and not allow_unenrolled:
            raise EnrolmentRequired()
        if not allows(actor.member.role, permission):
            raise Forbidden("Your role does not allow this.")
        return actor

    return Depends(dependency)


def stepped_up(actor: Actor, settings: Settings | None = None) -> bool:
    settings = settings or get_settings()
    at = actor.session.stepped_up_at
    return at is not None and datetime.now(UTC) - at <= timedelta(seconds=settings.step_up_s)


def require_step_up(actor: Actor) -> None:
    """For an action that changes who holds power or where data goes: a stolen
    session alone is not enough, it needs a code entered in the last few minutes."""
    if not stepped_up(actor):
        raise StepUpRequired()


@dataclass(slots=True)
class Scoped:
    """An actor and one of their organisation's applications."""

    actor: Actor
    application: Application


def application_scope(permission: Permission) -> Any:
    """`require(permission)` plus the application named in the path.

    The lookup filters on the actor's organisation, so another organisation's
    application returns the same 404 as one that does not exist: confirming an
    id is real is itself a disclosure. A Support agent additionally sees only
    the applications they are assigned to.
    """

    # `actor` takes its dependency as a default rather than inside Annotated:
    # annotations are strings under `from __future__ import annotations`, and
    # FastAPI resolves them against module globals, where `permission` (a
    # closure variable) does not exist.
    async def dependency(
        session: SessionDep,
        application_id: Annotated[uuid.UUID, Path()],
        actor: Actor = require(permission),
    ) -> Scoped:
        application = (
            await session.execute(
                select(Application).where(
                    Application.id == application_id,
                    Application.organization_id == actor.organization_id,
                )
            )
        ).scalar_one_or_none()
        if application is None or (
            assigned_only(actor.member.role)
            and await session.get(MemberApplication, (actor.member.id, application.id)) is None
        ):
            # Unassigned looks exactly like missing, for the same reason
            # another organisation's application does.
            raise NotFound("No such application.")
        return Scoped(actor=actor, application=application)

    return Depends(dependency)
