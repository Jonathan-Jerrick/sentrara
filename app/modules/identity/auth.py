"""Signing up, signing in, two-factor, sessions, and accepting an invite.

The session is an HttpOnly cookie, so a script running in the console finds
nothing it can steal. Sign-in answers identically for an unknown username, a
wrong password, a wrong code and a locked-out address; telling them apart would let
anyone test which usernames exist.

A failed attempt is counted in its own transaction. The request's transaction
rolls back when the refusal is raised, and a counter that rolled back with it
would never lock anything.
"""

from __future__ import annotations

import re
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import case, delete, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import csrf, passwords, totp
from app.core.config import Settings
from app.core.crypto import Sealed, constant_time_equals, hash_token, mint_token, seal, unseal
from app.core.errors import (
    BadRequest,
    Conflict,
    InvalidCredentials,
    NotFound,
    RateLimited,
    TotpRequired,
    Unauthenticated,
)
from app.core.logging import get_logger
from app.db.models import (
    Application,
    Invite,
    LoginFailure,
    Member,
    MemberApplication,
    MemberSession,
    Organization,
    PasswordReset,
    Role,
    SignupCode,
)
from app.db.redis import UNAVAILABLE, Purpose, client
from app.db.session import session_scope
from app.deps import SessionDep, SettingsDep, client_ip
from app.modules.audit.events import record
from app.modules.identity import lockout
from app.modules.identity.deps import Actor, enrolment_due, require, session_cookie
from app.modules.identity.permissions import Permission, allows, assigned_only, granted

logger = get_logger(__name__)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

USERNAME = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{1,37}[a-z0-9])$")
_SLUG_STRIP = re.compile(r"[^a-z0-9]+")

# Attempts per address per minute on the anonymous routes. The per-account
# lockout stops guessing one password; this stops one host spraying many.
_ATTEMPTS_PER_MINUTE = 10


# ---------------------------------------------------------------------------
# shapes
# ---------------------------------------------------------------------------


class MemberOut(BaseModel):
    id: str
    username: str
    role: str
    totp_enabled: bool


class OrganizationOut(BaseModel):
    id: str
    name: str
    slug: str


class ApplicationSummary(BaseModel):
    id: str
    name: str
    slug: str


class Me(BaseModel):
    member: MemberOut
    organization: OrganizationOut
    permissions: list[str]
    # True until an Owner, Admin or Privacy officer has turned two-factor on;
    # every other route refuses them until then.
    totp_required: bool
    applications: list[ApplicationSummary]


class SignupRequest(BaseModel):
    model_config = {"extra": "forbid"}

    organization_name: str = Field(min_length=2, max_length=200)
    username: str = Field(min_length=3, max_length=39)
    password: str = Field(min_length=1, max_length=passwords.MAX_LENGTH)
    signup_secret: str = Field(default="", max_length=200)


class LoginRequest(BaseModel):
    model_config = {"extra": "forbid"}

    username: str = Field(min_length=1, max_length=39)
    password: str = Field(min_length=1, max_length=passwords.MAX_LENGTH)
    code: str | None = Field(default=None, max_length=12)


class CodeRequest(BaseModel):
    model_config = {"extra": "forbid"}

    code: str = Field(min_length=6, max_length=12)


class TotpSetup(BaseModel):
    otpauth_uri: str
    # Shown for typing in by hand when the camera cannot read the code.
    secret: str
    qr_svg: str


class SessionOut(BaseModel):
    id: str
    created_at: str
    last_seen_at: str
    expires_at: str
    ip: str
    user_agent: str
    current: bool


class InviteToken(BaseModel):
    model_config = {"extra": "forbid"}

    token: str = Field(min_length=16, max_length=128)


class InvitePreview(BaseModel):
    organization: str
    role: str
    expires_at: str


class AcceptInvite(InviteToken):
    model_config = {"extra": "forbid"}

    username: str = Field(min_length=3, max_length=39)
    password: str = Field(min_length=1, max_length=passwords.MAX_LENGTH)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def normalise_username(raw: str) -> str:
    username = raw.strip().lower()
    if not USERNAME.match(username):
        raise BadRequest(
            "Usernames are 3–39 lowercase letters, numbers, hyphens or underscores, "
            "starting and ending with a letter or number.",
            param="username",
        )
    return username


def check_password(password: str, username: str) -> None:
    if reason := passwords.problem(password, username):
        raise BadRequest(reason, param="password")


async def username_taken(session: AsyncSession, username: str) -> bool:
    found = (
        await session.execute(select(Member.id).where(Member.username == username))
    ).scalar_one_or_none()
    return found is not None


async def _org_slug(session: AsyncSession, name: str) -> str:
    base = _SLUG_STRIP.sub("-", name.lower()).strip("-")[:48] or "org"
    taken = set(
        (await session.execute(select(Organization.slug).where(Organization.slug.like(f"{base}%"))))
        .scalars()
        .all()
    )
    if base not in taken:
        return base
    return next(f"{base}-{n}" for n in range(2, 10_000) if f"{base}-{n}" not in taken)


async def throttle(request: Request, bucket: str) -> None:
    """A fixed window per client address. Fails open: Redis being down must not
    make signing in impossible."""
    window = int(time.time() // 60)
    key = f"auth:{bucket}:{client_ip(request)}:{window}"
    try:
        redis = client(Purpose.RATELIMIT)
        used = await redis.incr(key)
        if used == 1:
            await redis.expire(key, 90)
    except UNAVAILABLE:
        logger.warning("auth rate limiter unavailable, attempt allowed through")
        return
    if used > _ATTEMPTS_PER_MINUTE:
        raise RateLimited(
            "Too many attempts from this address. Wait a minute and try again.",
            retry_after_s=60 - (time.time() % 60),
        )


def start_session(
    session: AsyncSession,
    response: Response,
    member: Member,
    request: Request,
    settings: Settings,
    *,
    stepped_up: bool = False,
) -> None:
    """`stepped_up` when a two-factor code was entered to get here, which counts
    as the fresh code a sensitive action asks for."""
    token = mint_token()
    now = datetime.now(UTC)
    session.add(
        MemberSession(
            organization_id=member.organization_id,
            member_id=member.id,
            token_hash=hash_token(token),
            created_at=now,
            last_seen_at=now,
            expires_at=now + timedelta(seconds=settings.session_absolute_s),
            ip=client_ip(request)[:64],
            user_agent=(request.headers.get("user-agent") or "")[:400],
            stepped_up_at=now if stepped_up else None,
        )
    )
    response.set_cookie(
        session_cookie(),
        token,
        max_age=settings.session_absolute_s,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
        path="/",
    )
    csrf.issue(response, secure=settings.secure_cookies)


async def describe(session: AsyncSession, member: Member, organization: Organization) -> Me:
    sees_applications = allows(member.role, Permission.DASHBOARDS_READ) or allows(
        member.role, Permission.APPLICATIONS_READ
    )
    query = (
        select(Application)
        .where(Application.organization_id == organization.id)
        .order_by(Application.created_at)
    )
    if assigned_only(member.role):
        query = query.join(
            MemberApplication,
            (MemberApplication.application_id == Application.id)
            & (MemberApplication.member_id == member.id),
        )
    applications = (await session.execute(query)).scalars().all() if sees_applications else []
    return Me(
        member=MemberOut(
            id=str(member.id),
            username=member.username,
            role=member.role,
            totp_enabled=member.totp_enabled,
        ),
        organization=OrganizationOut(
            id=str(organization.id), name=organization.name, slug=organization.slug
        ),
        permissions=granted(member.role),
        totp_required=enrolment_due(member),
        applications=[
            ApplicationSummary(id=str(a.id), name=a.name, slug=a.slug) for a in applications
        ],
    )


async def _locked(session: AsyncSession, member: Member, ip: str) -> bool:
    row = await session.get(LoginFailure, (member.id, ip))
    return row is not None and row.locked_until is not None and row.locked_until > datetime.now(UTC)


async def _count_failure(
    member: Member, request: Request, settings: Settings, *, action: str = "member.login_failed"
) -> None:
    """Count one failed attempt from this address, locking it out at the threshold.

    Keyed on (member, address): a stranger who knows a username can lock out
    only their own address, never the member signing in from somewhere else.
    One upsert, so two simultaneous failures cannot both read the same count.
    """
    ip = client_ip(request)[:64]
    now = datetime.now(UTC)
    until = now + timedelta(minutes=settings.lockout_minutes)
    insert_ = pg_insert(LoginFailure).values(
        member_id=member.id,
        ip=ip,
        organization_id=member.organization_id,
        failures=1,
        updated_at=now,
    )
    reached = LoginFailure.failures + 1 >= settings.max_failed_logins
    statement = insert_.on_conflict_do_update(
        index_elements=[LoginFailure.member_id, LoginFailure.ip],
        set_={
            "failures": case((reached, 0), else_=LoginFailure.failures + 1),
            "locked_until": case((reached, until), else_=LoginFailure.locked_until),
            "updated_at": now,
        },
    ).returning(LoginFailure.locked_until)
    async with session_scope() as own:
        locked = (await own.execute(statement)).scalar_one()
        await lockout.failed(own, member, ip, settings)
        record(
            own,
            organization_id=member.organization_id,
            member_id=member.id,
            action=action,
            target_type="member",
            target_id=member.id,
            after={"locked_until": locked.isoformat() if locked and locked > now else None},
            ip=ip,
        )


# ---------------------------------------------------------------------------
# routes
# ---------------------------------------------------------------------------


async def _claim_signup_code(session: AsyncSession, raw: str) -> bool:
    """Spends a one-time code from `python -m app.ops mint-signup-codes`. The
    claim is part of the signup's transaction, so a signup refused later (a
    username taken) leaves the code unspent."""
    if not raw:
        return False
    now = datetime.now(UTC)
    claimed = (
        await session.execute(
            update(SignupCode)
            .where(
                SignupCode.code_hash == hash_token(raw),
                SignupCode.used_at.is_(None),
                SignupCode.expires_at > now,
            )
            .values(used_at=now)
            .returning(SignupCode.id)
            .execution_options(synchronize_session=False)
        )
    ).scalar_one_or_none()
    return claimed is not None


@router.post("/signup", response_model=Me, status_code=201, summary="Create an organisation")
async def signup(
    body: SignupRequest,
    request: Request,
    response: Response,
    session: SessionDep,
    settings: SettingsDep,
) -> Me:
    """The person signing up becomes the organisation's Owner."""
    await throttle(request, "signup")
    if (
        settings.signup_secret
        and not constant_time_equals(body.signup_secret, settings.signup_secret)
        and not await _claim_signup_code(session, body.signup_secret)
    ):
        raise Unauthenticated("Invalid signup code.")

    username = normalise_username(body.username)
    check_password(body.password, username)
    if await username_taken(session, username):
        raise Conflict("That username is taken.", param="username")

    name = body.organization_name.strip()
    organization = Organization(name=name, slug=await _org_slug(session, name))
    session.add(organization)
    await session.flush()

    member = Member(
        organization_id=organization.id,
        username=username,
        password_hash=passwords.hash_password(body.password),
        role=Role.OWNER.value,
        last_login_at=datetime.now(UTC),
    )
    session.add(member)
    await session.flush()

    record(
        session,
        organization_id=organization.id,
        member_id=member.id,
        action="organization.created",
        target_type="organization",
        target_id=organization.id,
        after={"name": organization.name, "owner": username},
        ip=client_ip(request),
    )
    start_session(session, response, member, request, settings)
    await session.flush()
    await session.refresh(member)
    return await describe(session, member, organization)


async def lock_member(session: AsyncSession, member_id: uuid.UUID) -> Member | None:
    """The member's row, re-read and locked until this transaction ends, so
    sign-in, password and two-factor changes for one member run one at a time."""
    return (
        await session.execute(
            select(Member)
            .where(Member.id == member_id)
            # NO KEY UPDATE: serialises with itself, never with the key-share locks
            # that inserts referencing the member (a counted failure) take.
            .with_for_update(key_share=True)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


@router.post("/login", response_model=Me, summary="Sign in")
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    session: SessionDep,
    settings: SettingsDep,
) -> Me:
    await throttle(request, "login")

    username = body.username.strip().lower()
    member = (
        await session.execute(
            select(Member).where(Member.username == username, Member.status == "active")
        )
    ).scalar_one_or_none()

    now = datetime.now(UTC)
    locked = member is not None and (
        await _locked(session, member, client_ip(request)[:64])
        or await lockout.locked(session, member)
    )
    # Verified even when the answer is already known, so an unknown or locked
    # account costs the same time as a wrong password.
    password_ok = passwords.verify_password(
        member.password_hash if member is not None and not locked else None, body.password
    )
    if member is None:
        raise InvalidCredentials()
    if locked:
        # Still counted toward the hourly incident line, never toward a longer lock.
        await lockout.attempted_while_locked(member, request, settings)
        raise InvalidCredentials()
    if not password_ok:
        await _count_failure(member, request, settings)
        raise InvalidCredentials()

    # The hash just verified is the credential version: a reset or change that
    # committed since makes it stale, and the session must not start.
    verified = member.password_hash
    current = await lock_member(session, member.id)
    if current is None or current.status != "active" or current.password_hash != verified:
        raise InvalidCredentials()
    member = current

    if member.totp_enabled:
        if not body.code:
            raise TotpRequired()
        secret = unseal(
            Sealed(member.totp_secret_ciphertext or "", member.totp_secret_nonce or ""),
            settings.credential_key,
        )
        step = totp.verify(secret, body.code, last_step=member.totp_last_step)
        if step is None:
            await _count_failure(member, request, settings)
            raise InvalidCredentials()
        member.totp_last_step = step

    await session.execute(
        delete(LoginFailure).where(
            LoginFailure.member_id == member.id, LoginFailure.ip == client_ip(request)[:64]
        )
    )
    await lockout.succeeded(session, member)
    member.last_login_at = now
    if passwords.needs_rehash(member.password_hash):
        member.password_hash = passwords.hash_password(body.password)

    organization = await session.get(Organization, member.organization_id)
    if organization is None:
        raise InvalidCredentials()

    record(
        session,
        organization_id=organization.id,
        member_id=member.id,
        action="member.login",
        target_type="member",
        target_id=member.id,
        ip=client_ip(request),
    )
    start_session(session, response, member, request, settings, stepped_up=member.totp_enabled)
    return await describe(session, member, organization)


@router.post("/logout", status_code=204, summary="Sign out")
async def logout(
    request: Request, response: Response, session: SessionDep, settings: SettingsDep
) -> None:
    """Revokes the session server side as well as clearing the cookie, so a copy
    taken beforehand stops working too."""
    raw = request.cookies.get(session_cookie())
    if raw:
        row = (
            await session.execute(
                select(MemberSession).where(MemberSession.token_hash == hash_token(raw))
            )
        ).scalar_one_or_none()
        if row is not None and row.revoked_at is None:
            row.revoked_at = datetime.now(UTC)
            record(
                session,
                organization_id=row.organization_id,
                member_id=row.member_id,
                action="member.logout",
                target_type="session",
                target_id=row.id,
                ip=client_ip(request),
            )
    response.delete_cookie(
        session_cookie(), path="/", httponly=True, secure=settings.secure_cookies
    )


@router.get("/me", response_model=Me, summary="The signed-in member")
async def me(
    actor: Annotated[Actor, require(Permission.ACCOUNT, allow_unenrolled=True)],
    session: SessionDep,
) -> Me:
    return await describe(session, actor.member, actor.organization)


# ---------------------------------------------------------------------------
# two-factor
# ---------------------------------------------------------------------------


@router.post("/totp/setup", response_model=TotpSetup, summary="Start two-factor enrolment")
async def totp_setup(
    actor: Annotated[Actor, require(Permission.ACCOUNT, allow_unenrolled=True)],
    session: SessionDep,
    settings: SettingsDep,
) -> TotpSetup:
    """A new secret, stored encrypted and not yet active.

    Calling it again before verifying replaces the pending secret, which is
    what someone whose first scan failed needs. Once enabled it is refused:
    replacing a working second factor must not be one request away from a
    stolen session.
    """
    member = actor.member
    secret = totp.new_secret()
    sealed = seal(secret, settings.credential_key)
    # One conditional write: a verification that committed first makes this
    # match nothing, so a working second factor is never replaced.
    replaced = (
        await session.execute(
            update(Member)
            .where(Member.id == member.id, Member.totp_enabled.is_(False))
            .values(
                totp_secret_ciphertext=sealed.ciphertext,
                totp_secret_nonce=sealed.nonce,
                totp_last_step=None,
            )
            .returning(Member.id)
            .execution_options(synchronize_session=False)
        )
    ).scalar_one_or_none()
    if replaced is None:
        raise Conflict("Two-factor is already on for this account.")

    uri = totp.provisioning_uri(secret, member.username)
    return TotpSetup(otpauth_uri=uri, secret=secret, qr_svg=totp.qr_svg(uri))


@router.post("/totp/verify", response_model=Me, summary="Confirm two-factor enrolment")
async def totp_verify(
    body: CodeRequest,
    request: Request,
    actor: Annotated[Actor, require(Permission.ACCOUNT, allow_unenrolled=True)],
    session: SessionDep,
    settings: SettingsDep,
) -> Me:
    member = await lock_member(session, actor.member.id) or actor.member
    if member.totp_enabled:
        raise Conflict("Two-factor is already on for this account.")
    if not member.totp_secret_ciphertext or not member.totp_secret_nonce:
        raise BadRequest("Start two-factor setup first.")

    secret = unseal(
        Sealed(member.totp_secret_ciphertext, member.totp_secret_nonce), settings.credential_key
    )
    step = totp.verify(secret, body.code, last_step=member.totp_last_step)
    if step is None:
        raise BadRequest("That code is not right. Check the time on your phone.", param="code")

    member.totp_enabled = True
    member.totp_enforced = True
    member.totp_last_step = step
    actor.session.stepped_up_at = datetime.now(UTC)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=member.id,
        action="member.totp_enabled",
        target_type="member",
        target_id=member.id,
        ip=client_ip(request),
    )
    return await describe(session, member, actor.organization)


@router.post("/step-up", status_code=204, summary="Confirm a sensitive action with a code")
async def step_up(
    body: CodeRequest,
    request: Request,
    actor: Annotated[Actor, require(Permission.ACCOUNT)],
    session: SessionDep,
    settings: SettingsDep,
) -> None:
    """A fresh code on this session, for the actions that ask for one. A wrong
    code counts toward the account's lock like a failed sign-in, so a stolen
    session cannot guess its way through."""
    await throttle(request, "step-up")
    member = await lock_member(session, actor.member.id) or actor.member
    if await lockout.locked(session, member):
        raise BadRequest("That code is not right.", param="code")
    secret = unseal(
        Sealed(member.totp_secret_ciphertext or "", member.totp_secret_nonce or ""),
        settings.credential_key,
    )
    step = totp.verify(secret, body.code, last_step=member.totp_last_step)
    if step is None:
        await _count_failure(member, request, settings, action="member.step_up_failed")
        raise BadRequest("That code is not right.", param="code")
    member.totp_last_step = step
    actor.session.stepped_up_at = datetime.now(UTC)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=member.id,
        action="member.step_up",
        target_type="session",
        target_id=actor.session.id,
        ip=client_ip(request),
    )


# ---------------------------------------------------------------------------
# sessions
# ---------------------------------------------------------------------------


def session_out(row: MemberSession, current: uuid.UUID | None) -> SessionOut:
    return SessionOut(
        id=str(row.id),
        created_at=row.created_at.isoformat(),
        last_seen_at=row.last_seen_at.isoformat(),
        expires_at=row.expires_at.isoformat(),
        ip=row.ip,
        user_agent=row.user_agent,
        current=row.id == current,
    )


async def active_sessions(
    session: AsyncSession, organization_id: uuid.UUID, member_id: uuid.UUID
) -> list[MemberSession]:
    return list(
        (
            await session.execute(
                select(MemberSession)
                .where(
                    MemberSession.organization_id == organization_id,
                    MemberSession.member_id == member_id,
                    MemberSession.revoked_at.is_(None),
                    MemberSession.expires_at > datetime.now(UTC),
                )
                .order_by(MemberSession.last_seen_at.desc())
            )
        )
        .scalars()
        .all()
    )


@router.get("/sessions", response_model=list[SessionOut], summary="Your active sessions")
async def my_sessions(
    actor: Annotated[Actor, require(Permission.ACCOUNT)], session: SessionDep
) -> list[SessionOut]:
    rows = await active_sessions(session, actor.organization_id, actor.member.id)
    return [session_out(row, actor.session.id) for row in rows]


@router.delete("/sessions/{session_id}", status_code=204, summary="End a session")
async def end_session(
    session_id: uuid.UUID,
    request: Request,
    actor: Annotated[Actor, require(Permission.ACCOUNT)],
    session: SessionDep,
) -> None:
    """Your own, always. Anyone else's in your organisation, if you are an Owner."""
    row = (
        await session.execute(
            select(MemberSession).where(
                MemberSession.id == session_id,
                MemberSession.organization_id == actor.organization_id,
            )
        )
    ).scalar_one_or_none()
    mine = row is not None and row.member_id == actor.member.id
    if row is None or not (mine or allows(actor.member.role, Permission.MEMBERS_MANAGE)):
        raise NotFound("No such session.")

    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        record(
            session,
            organization_id=actor.organization_id,
            member_id=actor.member.id,
            action="session.revoked",
            target_type="session",
            target_id=row.id,
            after={"member_id": str(row.member_id)},
            ip=client_ip(request),
        )


# ---------------------------------------------------------------------------
# invites, from the invitee's side
# ---------------------------------------------------------------------------


async def _open_invite(session: AsyncSession, token: str) -> Invite:
    invite = (
        await session.execute(select(Invite).where(Invite.token_hash == hash_token(token)))
    ).scalar_one_or_none()
    # One answer for unknown, used, revoked and expired: the difference is no
    # use to the invitee and tells a guesser which tokens once existed.
    if (
        invite is None
        or invite.accepted_at is not None
        or invite.revoked_at is not None
        or invite.expires_at <= datetime.now(UTC)
    ):
        raise NotFound("This invite link is not valid. Ask for a new one.")
    return invite


@router.post("/invites/preview", response_model=InvitePreview, summary="What an invite is for")
async def preview_invite(body: InviteToken, request: Request, session: SessionDep) -> InvitePreview:
    """POST with the token in the body, not GET with it in the path, so the token
    never lands in an access log."""
    await throttle(request, "invite")
    invite = await _open_invite(session, body.token)
    organization = await session.get(Organization, invite.organization_id)
    return InvitePreview(
        organization=organization.name if organization else "",
        role=invite.role,
        expires_at=invite.expires_at.isoformat(),
    )


@router.post("/invites/accept", response_model=Me, status_code=201, summary="Accept an invite")
async def accept_invite(
    body: AcceptInvite,
    request: Request,
    response: Response,
    session: SessionDep,
    settings: SettingsDep,
) -> Me:
    await throttle(request, "invite")
    invite = await _open_invite(session, body.token)
    now = datetime.now(UTC)
    # Claimed before the member exists, in the same transaction: a second
    # acceptance waits on this row and then matches nothing; a failure below
    # rolls the claim back and the link still works.
    claimed = (
        await session.execute(
            update(Invite)
            .where(
                Invite.id == invite.id,
                Invite.accepted_at.is_(None),
                Invite.revoked_at.is_(None),
                Invite.expires_at > now,
            )
            .values(accepted_at=now)
            .returning(Invite.id)
            .execution_options(synchronize_session=False)
        )
    ).scalar_one_or_none()
    if claimed is None:
        raise NotFound("This invite link is not valid. Ask for a new one.")

    username = normalise_username(body.username)
    check_password(body.password, username)
    if await username_taken(session, username):
        raise Conflict("That username is taken.", param="username")

    organization = await session.get(Organization, invite.organization_id)
    if organization is None:
        raise NotFound("This invite link is not valid. Ask for a new one.")

    member = Member(
        organization_id=organization.id,
        username=username,
        password_hash=passwords.hash_password(body.password),
        role=invite.role,
        last_login_at=now,
    )
    session.add(member)
    await session.flush()

    await session.execute(
        update(Invite)
        .where(Invite.id == invite.id)
        .values(accepted_by=member.id)
        .execution_options(synchronize_session=False)
    )
    record(
        session,
        organization_id=organization.id,
        member_id=member.id,
        action="invite.accepted",
        target_type="invite",
        target_id=invite.id,
        after={"username": username, "role": invite.role},
        ip=client_ip(request),
    )
    start_session(session, response, member, request, settings)
    await session.flush()
    await session.refresh(member)
    return await describe(session, member, organization)


# ---------------------------------------------------------------------------
# passwords
# ---------------------------------------------------------------------------


class PasswordChange(BaseModel):
    model_config = {"extra": "forbid"}

    current_password: str = Field(min_length=1, max_length=passwords.MAX_LENGTH)
    new_password: str = Field(min_length=1, max_length=passwords.MAX_LENGTH)


class ResetPreview(BaseModel):
    organization: str
    username: str
    expires_at: str


class ResetComplete(InviteToken):
    model_config = {"extra": "forbid"}

    password: str = Field(min_length=1, max_length=passwords.MAX_LENGTH)


async def revoke_sessions(
    session: AsyncSession, member: Member, *, keep: uuid.UUID | None = None
) -> int:
    """End a member's sessions, optionally keeping the one making the request."""
    scope = [
        MemberSession.organization_id == member.organization_id,
        MemberSession.member_id == member.id,
        MemberSession.revoked_at.is_(None),
    ]
    if keep is not None:
        scope.append(MemberSession.id != keep)
    result = await session.execute(
        update(MemberSession).where(*scope).values(revoked_at=datetime.now(UTC))
    )
    return int(getattr(result, "rowcount", 0) or 0)


@router.post("/password", status_code=204, summary="Change your password")
async def change_password(
    body: PasswordChange,
    request: Request,
    actor: Annotated[Actor, require(Permission.ACCOUNT, allow_unenrolled=True)],
    session: SessionDep,
) -> None:
    """Every other session of this member ends, so a password changed because it
    leaked also shuts out whoever used it."""
    await throttle(request, "password")
    member = await lock_member(session, actor.member.id) or actor.member
    if not passwords.verify_password(member.password_hash, body.current_password):
        raise BadRequest("The current password is not right.", param="current_password")
    check_password(body.new_password, member.username)
    if body.new_password == body.current_password:
        raise BadRequest("Choose a password you have not just used.", param="new_password")

    member.password_hash = passwords.hash_password(body.new_password)
    ended = await revoke_sessions(session, member, keep=actor.session.id)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=member.id,
        action="member.password_changed",
        target_type="member",
        target_id=member.id,
        after={"other_sessions_ended": ended},
        ip=client_ip(request),
    )


async def _open_reset(session: AsyncSession, token: str) -> PasswordReset:
    reset = (
        await session.execute(
            select(PasswordReset).where(PasswordReset.token_hash == hash_token(token))
        )
    ).scalar_one_or_none()
    if reset is None or reset.used_at is not None or reset.expires_at <= datetime.now(UTC):
        raise NotFound("This reset link is not valid. Ask for a new one.")
    return reset


async def _reset_member(session: AsyncSession, reset: PasswordReset) -> Member:
    member = await session.get(Member, reset.member_id)
    if member is None or member.status != "active":
        raise NotFound("This reset link is not valid. Ask for a new one.")
    return member


@router.post(
    "/password-reset/preview", response_model=ResetPreview, summary="Whose reset link this is"
)
async def preview_reset(body: InviteToken, request: Request, session: SessionDep) -> ResetPreview:
    await throttle(request, "reset")
    reset = await _open_reset(session, body.token)
    member = await _reset_member(session, reset)
    organization = await session.get(Organization, reset.organization_id)
    return ResetPreview(
        organization=organization.name if organization else "",
        username=member.username,
        expires_at=reset.expires_at.isoformat(),
    )


@router.post("/password-reset/complete", status_code=204, summary="Set a new password")
async def complete_reset(body: ResetComplete, request: Request, session: SessionDep) -> None:
    """Sets the password, ends every session and clears lockouts. Two-factor is
    untouched, so the next sign-in still asks for a code."""
    await throttle(request, "reset")
    reset = await _open_reset(session, body.token)
    member = await _reset_member(session, reset)
    check_password(body.password, member.username)

    now = datetime.now(UTC)
    claimed = (
        await session.execute(
            update(PasswordReset)
            .where(
                PasswordReset.id == reset.id,
                PasswordReset.used_at.is_(None),
                PasswordReset.expires_at > now,
            )
            .values(used_at=now)
            .returning(PasswordReset.id)
            .execution_options(synchronize_session=False)
        )
    ).scalar_one_or_none()
    locked = await lock_member(session, member.id)
    if claimed is None or locked is None or locked.status != "active":
        raise NotFound("This reset link is not valid. Ask for a new one.")
    member = locked

    member.password_hash = passwords.hash_password(body.password)
    await revoke_sessions(session, member)
    await session.execute(delete(LoginFailure).where(LoginFailure.member_id == member.id))
    await lockout.clear(session, member)
    record(
        session,
        organization_id=member.organization_id,
        member_id=member.id,
        action="member.password_reset",
        target_type="member",
        target_id=member.id,
        after={"reset_id": str(reset.id)},
        ip=client_ip(request),
    )
