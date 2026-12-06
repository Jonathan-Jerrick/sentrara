"""The organisation, its members, and the invites that bring new ones in.

Removal is a status rather than a delete, and it revokes every session the
member holds, so a removed person is signed out on their next request rather
than when their cookie happens to expire.
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from typing import Annotated

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import hash_token, mint_token
from app.core.errors import Conflict, Forbidden, NotFound
from app.core.schema import number
from app.db.models import (
    Application,
    Invite,
    Member,
    MemberApplication,
    MemberSession,
    Organization,
    PasswordReset,
    Role,
)
from app.deps import SessionDep, client_ip
from app.modules.audit.events import record
from app.modules.identity.auth import (
    OrganizationOut,
    SessionOut,
    active_sessions,
    revoke_sessions,
    session_out,
)
from app.modules.identity.deps import Actor, require, require_step_up
from app.modules.identity.permissions import Permission, allows

router = APIRouter(prefix="/api/v1", tags=["members"])

_INVITE_TTL_DAYS = 7


class OrganizationPatch(BaseModel):
    model_config = {"extra": "forbid"}

    name: str = Field(min_length=2, max_length=200)


class MemberRow(BaseModel):
    id: str
    username: str
    role: str
    totp_enabled: bool
    last_login_at: str | None
    created_at: str
    active_sessions: int


class RoleChange(BaseModel):
    model_config = {"extra": "forbid"}

    role: Role


class InviteRequest(BaseModel):
    model_config = {"extra": "forbid"}

    role: Role
    expires_in_days: int = Field(default=_INVITE_TTL_DAYS, ge=1, le=30)


class InviteRow(BaseModel):
    id: str
    role: str
    created_at: str
    expires_at: str
    created_by: str | None
    status: str


class CreatedInvite(BaseModel):
    invite: InviteRow
    # Shown once. Only its hash is stored, so a lost link means a new invite.
    token: str


# ---------------------------------------------------------------------------
# the organisation
# ---------------------------------------------------------------------------


@router.get("/organization", response_model=OrganizationOut, summary="Your organisation")
async def get_organization(
    actor: Annotated[Actor, require(Permission.ACCOUNT)],
) -> OrganizationOut:
    org = actor.organization
    return OrganizationOut(id=str(org.id), name=org.name, slug=org.slug)


@router.patch("/organization", response_model=OrganizationOut, summary="Rename the organisation")
async def update_organization(
    body: OrganizationPatch,
    request: Request,
    actor: Annotated[Actor, require(Permission.ORGANIZATION_MANAGE)],
    session: SessionDep,
) -> OrganizationOut:
    org = actor.organization
    before = {"name": org.name}
    org.name = body.name.strip()
    record(
        session,
        organization_id=org.id,
        member_id=actor.member.id,
        action="organization.updated",
        target_type="organization",
        target_id=org.id,
        before=before,
        after={"name": org.name},
        ip=client_ip(request),
    )
    return OrganizationOut(id=str(org.id), name=org.name, slug=org.slug)


class RupeeRate(BaseModel):
    model_config = {"extra": "forbid"}

    inr_per_usd: Annotated[Decimal, number(0, 10_000, exclusive_minimum=True)] = Field(
        gt=0, le=10_000, decimal_places=4
    )
    as_of: date


@router.put("/organization/rupee-rate", summary="Rupees per dollar for showing cost in INR")
async def set_rupee_rate(
    body: RupeeRate,
    request: Request,
    actor: Annotated[Actor, require(Permission.ORGANIZATION_MANAGE)],
    session: SessionDep,
) -> dict[str, str]:
    """Entered by the Owner with the date it held; Sentrara calls no rate service."""
    org = await session.get(Organization, actor.organization_id)
    assert org is not None
    before = {
        "inr_per_usd": str(org.inr_per_usd) if org.inr_per_usd is not None else None,
        "as_of": org.inr_rate_as_of.isoformat() if org.inr_rate_as_of else None,
    }
    org.inr_per_usd = body.inr_per_usd
    org.inr_rate_as_of = body.as_of
    after = {"inr_per_usd": str(body.inr_per_usd), "as_of": body.as_of.isoformat()}
    record(
        session,
        organization_id=org.id,
        member_id=actor.member.id,
        action="organization.rupee_rate",
        target_type="organization",
        target_id=org.id,
        before=before,
        after=after,
        ip=client_ip(request),
    )
    return after


# ---------------------------------------------------------------------------
# members
# ---------------------------------------------------------------------------


async def _member(
    session: AsyncSession, actor: Actor, member_id: uuid.UUID, *, lock: bool = False
) -> Member:
    query = select(Member).where(
        Member.id == member_id,
        Member.organization_id == actor.organization_id,
        Member.status == "active",
    )
    if lock:
        query = query.with_for_update(key_share=True).execution_options(populate_existing=True)
    member = (await session.execute(query)).scalar_one_or_none()
    if member is None:
        raise NotFound("No such member.")
    return member


async def _owners(session: AsyncSession, organization_id: uuid.UUID) -> int:
    return int(
        (
            await session.execute(
                select(func.count())
                .select_from(Member)
                .where(
                    Member.organization_id == organization_id,
                    Member.role == Role.OWNER.value,
                    Member.status == "active",
                )
            )
        ).scalar_one()
    )


async def _one_at_a_time(session: AsyncSession, actor: Actor, permission: Permission) -> None:
    """Role changes and removals in one organisation run one at a time, under a
    lock on its row, and the actor's own standing is read again inside it: two
    Owners demoting each other at once must not leave the organisation with none."""
    await session.execute(
        select(Organization.id)
        .where(Organization.id == actor.organization_id)
        # NO KEY UPDATE, so rows that merely reference the organisation never wait.
        .with_for_update(key_share=True)
    )
    me = (
        await session.execute(
            select(Member)
            .where(Member.id == actor.member.id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if me is None or me.status != "active" or not allows(me.role, permission):
        raise Forbidden("Your role no longer allows this.")


def _guard_change(actor: Actor, target: Member) -> None:
    if target.id == actor.member.id:
        # A member cannot change or remove themselves, so nobody demotes
        # their way out of the last Owner seat by accident.
        raise Forbidden("Ask another Owner to change your own role or remove you.")


@router.get("/members", response_model=list[MemberRow], summary="Members")
async def list_members(
    actor: Annotated[Actor, require(Permission.MEMBERS_INVITE)], session: SessionDep
) -> list[MemberRow]:
    live = (
        select(MemberSession.member_id, func.count().label("n"))
        .where(
            MemberSession.organization_id == actor.organization_id,
            MemberSession.revoked_at.is_(None),
            MemberSession.expires_at > datetime.now(UTC),
        )
        .group_by(MemberSession.member_id)
        .subquery()
    )
    rows = (
        await session.execute(
            select(Member, func.coalesce(live.c.n, 0))
            .outerjoin(live, live.c.member_id == Member.id)
            .where(Member.organization_id == actor.organization_id, Member.status == "active")
            .order_by(Member.created_at)
        )
    ).all()
    return [
        MemberRow(
            id=str(m.id),
            username=m.username,
            role=m.role,
            totp_enabled=m.totp_enabled,
            last_login_at=m.last_login_at.isoformat() if m.last_login_at else None,
            created_at=m.created_at.isoformat(),
            active_sessions=int(n),
        )
        for m, n in rows
    ]


@router.patch("/members/{member_id}", response_model=MemberRow, summary="Change a member's role")
async def change_role(
    member_id: uuid.UUID,
    body: RoleChange,
    request: Request,
    actor: Annotated[Actor, require(Permission.MEMBERS_MANAGE)],
    session: SessionDep,
) -> MemberRow:
    await _one_at_a_time(session, actor, Permission.MEMBERS_MANAGE)
    target = await _member(session, actor, member_id, lock=True)
    _guard_change(actor, target)
    require_step_up(actor)
    if (
        target.role == Role.OWNER.value
        and body.role is not Role.OWNER
        and await _owners(session, actor.organization_id) <= 1
    ):
        raise Conflict("An organisation needs at least one Owner.")

    before = {"role": target.role}
    target.role = body.role.value
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="member.role_changed",
        target_type="member",
        target_id=target.id,
        before=before,
        after={"role": target.role},
        ip=client_ip(request),
    )
    await session.flush()
    await session.refresh(target)
    sessions = await active_sessions(session, actor.organization_id, target.id)
    return MemberRow(
        id=str(target.id),
        username=target.username,
        role=target.role,
        totp_enabled=target.totp_enabled,
        last_login_at=target.last_login_at.isoformat() if target.last_login_at else None,
        created_at=target.created_at.isoformat(),
        active_sessions=len(sessions),
    )


@router.delete("/members/{member_id}", status_code=204, summary="Remove a member")
async def remove_member(
    member_id: uuid.UUID,
    request: Request,
    actor: Annotated[Actor, require(Permission.MEMBERS_MANAGE)],
    session: SessionDep,
) -> None:
    await _one_at_a_time(session, actor, Permission.MEMBERS_MANAGE)
    target = await _member(session, actor, member_id, lock=True)
    _guard_change(actor, target)
    require_step_up(actor)
    if target.role == Role.OWNER.value and await _owners(session, actor.organization_id) <= 1:
        raise Conflict("An organisation needs at least one Owner.")

    target.status = "removed"
    await session.execute(
        update(MemberSession)
        .where(
            MemberSession.organization_id == actor.organization_id,
            MemberSession.member_id == target.id,
            MemberSession.revoked_at.is_(None),
        )
        .values(revoked_at=datetime.now(UTC))
    )
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="member.removed",
        target_type="member",
        target_id=target.id,
        before={"username": target.username, "role": target.role},
        ip=client_ip(request),
    )


@router.get(
    "/members/{member_id}/sessions",
    response_model=list[SessionOut],
    summary="A member's active sessions",
)
async def member_sessions(
    member_id: uuid.UUID,
    actor: Annotated[Actor, require(Permission.MEMBERS_MANAGE)],
    session: SessionDep,
) -> list[SessionOut]:
    target = await _member(session, actor, member_id)
    rows = await active_sessions(session, actor.organization_id, target.id)
    return [session_out(row, actor.session.id) for row in rows]


# ---------------------------------------------------------------------------
# invites
# ---------------------------------------------------------------------------


def _invite_row(invite: Invite, created_by: str | None) -> InviteRow:
    now = datetime.now(UTC)
    if invite.accepted_at:
        status = "accepted"
    elif invite.revoked_at:
        status = "revoked"
    elif invite.expires_at <= now:
        status = "expired"
    else:
        status = "pending"
    return InviteRow(
        id=str(invite.id),
        role=invite.role,
        created_at=invite.created_at.isoformat(),
        expires_at=invite.expires_at.isoformat(),
        created_by=created_by,
        status=status,
    )


@router.get("/invites", response_model=list[InviteRow], summary="Invites")
async def list_invites(
    actor: Annotated[Actor, require(Permission.MEMBERS_INVITE)], session: SessionDep
) -> list[InviteRow]:
    rows = (
        await session.execute(
            select(Invite, Member.username)
            .outerjoin(Member, Member.id == Invite.created_by)
            .where(Invite.organization_id == actor.organization_id)
            .order_by(Invite.created_at.desc())
            .limit(100)
        )
    ).all()
    return [_invite_row(invite, username) for invite, username in rows]


@router.post("/invites", response_model=CreatedInvite, status_code=201, summary="Invite someone")
async def create_invite(
    body: InviteRequest,
    request: Request,
    actor: Annotated[Actor, require(Permission.MEMBERS_INVITE)],
    session: SessionDep,
) -> CreatedInvite:
    if body.role is Role.OWNER and actor.member.role != Role.OWNER.value:
        raise Forbidden("Only an Owner can invite another Owner.")

    token = mint_token()
    invite = Invite(
        organization_id=actor.organization_id,
        role=body.role.value,
        token_hash=hash_token(token),
        expires_at=datetime.now(UTC) + timedelta(days=body.expires_in_days),
        created_by=actor.member.id,
    )
    session.add(invite)
    await session.flush()
    await session.refresh(invite)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="invite.created",
        target_type="invite",
        target_id=invite.id,
        after={"role": invite.role, "expires_at": invite.expires_at.isoformat()},
        ip=client_ip(request),
    )
    return CreatedInvite(invite=_invite_row(invite, actor.member.username), token=token)


@router.delete("/invites/{invite_id}", status_code=204, summary="Revoke an invite")
async def revoke_invite(
    invite_id: uuid.UUID,
    request: Request,
    actor: Annotated[Actor, require(Permission.MEMBERS_INVITE)],
    session: SessionDep,
) -> None:
    invite = (
        await session.execute(
            select(Invite).where(
                Invite.id == invite_id, Invite.organization_id == actor.organization_id
            )
        )
    ).scalar_one_or_none()
    if invite is None:
        raise NotFound("No such invite.")
    if invite.role == Role.OWNER.value and actor.member.role != Role.OWNER.value:
        raise Forbidden("Only an Owner can revoke an Owner invite.")
    if invite.accepted_at is None and invite.revoked_at is None:
        invite.revoked_at = datetime.now(UTC)
        record(
            session,
            organization_id=actor.organization_id,
            member_id=actor.member.id,
            action="invite.revoked",
            target_type="invite",
            target_id=invite.id,
            ip=client_ip(request),
        )


# ---------------------------------------------------------------------------
# recovery
# ---------------------------------------------------------------------------

# Short, because the link is a password in transit until it is used.
_RESET_TTL = timedelta(hours=1)


class CreatedReset(BaseModel):
    expires_at: str
    # Shown once; only its hash is stored.
    token: str


def _guard_recovery(actor: Actor, target: Member) -> None:
    if target.id == actor.member.id:
        # From a session that may have been stolen, resetting your own second
        # factor or issuing yourself a reset link would hand over the account.
        raise Forbidden("Change your own password under Account; ask another admin for the rest.")
    if target.role == Role.OWNER.value and actor.member.role != Role.OWNER.value:
        raise Forbidden("Only an Owner can recover an Owner's account.")


@router.post(
    "/members/{member_id}/two-factor/reset",
    response_model=MemberRow,
    summary="Reset a member's two-factor",
)
async def reset_two_factor(
    member_id: uuid.UUID,
    request: Request,
    actor: Annotated[Actor, require(Permission.MEMBERS_RECOVER)],
    session: SessionDep,
) -> MemberRow:
    """For a lost phone. The member is signed out everywhere and must enrol again
    at their next sign-in, whatever their role."""
    target = await _member(session, actor, member_id)
    _guard_recovery(actor, target)
    require_step_up(actor)

    before = {"totp_enabled": target.totp_enabled}
    target.totp_enabled = False
    target.totp_enforced = True
    target.totp_secret_ciphertext = None
    target.totp_secret_nonce = None
    target.totp_last_step = None
    ended = await revoke_sessions(session, target)
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="member.totp_reset",
        target_type="member",
        target_id=target.id,
        before=before,
        after={"totp_enabled": False, "sessions_ended": ended},
        ip=client_ip(request),
    )
    await session.flush()
    await session.refresh(target)
    return MemberRow(
        id=str(target.id),
        username=target.username,
        role=target.role,
        totp_enabled=target.totp_enabled,
        last_login_at=target.last_login_at.isoformat() if target.last_login_at else None,
        created_at=target.created_at.isoformat(),
        active_sessions=0,
    )


@router.post(
    "/members/{member_id}/password-reset",
    response_model=CreatedReset,
    status_code=201,
    summary="Issue a password-reset link",
)
async def issue_password_reset(
    member_id: uuid.UUID,
    request: Request,
    actor: Annotated[Actor, require(Permission.MEMBERS_RECOVER)],
    session: SessionDep,
) -> CreatedReset:
    """A one-time link to copy and send by hand. Any earlier unused link for the
    same member stops working, so only the newest one is ever live: the target
    is locked, so two at once are issued one after the other."""
    target = await _member(session, actor, member_id, lock=True)
    _guard_recovery(actor, target)
    require_step_up(actor)

    now = datetime.now(UTC)
    await session.execute(
        update(PasswordReset)
        .where(
            PasswordReset.organization_id == actor.organization_id,
            PasswordReset.member_id == target.id,
            PasswordReset.used_at.is_(None),
            PasswordReset.expires_at > now,
        )
        .values(expires_at=now)
    )
    token = mint_token()
    reset = PasswordReset(
        organization_id=actor.organization_id,
        member_id=target.id,
        token_hash=hash_token(token),
        expires_at=now + _RESET_TTL,
        created_by=actor.member.id,
    )
    session.add(reset)
    await session.flush()
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action="member.password_reset_issued",
        target_type="member",
        target_id=target.id,
        after={"expires_at": reset.expires_at.isoformat()},
        ip=client_ip(request),
    )
    return CreatedReset(expires_at=reset.expires_at.isoformat(), token=token)


# ---------------------------------------------------------------------------
# application assignment
# ---------------------------------------------------------------------------


class Assignment(BaseModel):
    model_config = {"extra": "forbid"}

    application_ids: list[uuid.UUID] = Field(default_factory=list, max_length=500)


class AssignedApplication(BaseModel):
    id: str
    name: str


async def _assigned(
    session: AsyncSession, actor: Actor, member: Member
) -> list[AssignedApplication]:
    rows = (
        await session.execute(
            select(Application.id, Application.name)
            .join(
                MemberApplication,
                (MemberApplication.application_id == Application.id)
                & (MemberApplication.member_id == member.id),
            )
            .where(Application.organization_id == actor.organization_id)
            .order_by(Application.name)
        )
    ).all()
    return [AssignedApplication(id=str(row.id), name=row.name) for row in rows]


@router.get(
    "/members/{member_id}/applications",
    response_model=list[AssignedApplication],
    summary="Applications a member is assigned to",
)
async def member_applications(
    member_id: uuid.UUID,
    actor: Annotated[Actor, require(Permission.MEMBERS_ASSIGN)],
    session: SessionDep,
) -> list[AssignedApplication]:
    return await _assigned(session, actor, await _member(session, actor, member_id))


@router.put(
    "/members/{member_id}/applications",
    response_model=list[AssignedApplication],
    summary="Set a member's applications",
)
async def assign_applications(
    member_id: uuid.UUID,
    body: Assignment,
    request: Request,
    actor: Annotated[Actor, require(Permission.MEMBERS_ASSIGN)],
    session: SessionDep,
) -> list[AssignedApplication]:
    """Replaces the member's set. It is what scopes a Support agent: they see
    only these applications' dashboards and customers. The member is locked,
    so two replacements at once end with one of them whole, never a mixture."""
    target = await _member(session, actor, member_id, lock=True)
    wanted = set(body.application_ids)
    found = set(
        (
            await session.execute(
                select(Application.id).where(
                    Application.organization_id == actor.organization_id,
                    Application.id.in_(wanted),
                )
            )
        )
        .scalars()
        .all()
    )
    if found != wanted:
        raise NotFound("No such application.", param="application_ids")

    before = [a.id for a in await _assigned(session, actor, target)]
    await session.execute(
        delete(MemberApplication).where(
            MemberApplication.organization_id == actor.organization_id,
            MemberApplication.member_id == target.id,
        )
    )
    for application_id in sorted(wanted, key=str):
        session.add(
            MemberApplication(
                member_id=target.id,
                application_id=application_id,
                organization_id=actor.organization_id,
                assigned_by=actor.member.id,
            )
        )
    await session.flush()
    after = await _assigned(session, actor, target)
    if sorted(before) != sorted(a.id for a in after):
        record(
            session,
            organization_id=actor.organization_id,
            member_id=actor.member.id,
            action="member.applications_assigned",
            target_type="member",
            target_id=target.id,
            before={"application_ids": sorted(before)},
            after={"application_ids": sorted(a.id for a in after)},
            ip=client_ip(request),
        )
    return after
