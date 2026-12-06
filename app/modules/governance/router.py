"""Writing, versioning, approving and previewing policies. Enforcing needs an Admin
or Owner who is not the revision's author; preview replays stored counts only."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import BadRequest, Conflict, Forbidden, NotFound
from app.core.logging import get_logger
from app.db.models import Application, CallRecord, Member, Policy, PolicyRevision
from app.deps import SessionDep, client_ip
from app.modules.audit.events import record
from app.modules.governance.engine import (
    MODE_AWAITING,
    MODE_DRAFT,
    MODE_ENFORCE,
    MODE_OFF,
    MODE_SHADOW,
)
from app.modules.governance.rules import Outcome, Phase, PolicyDefinition, evaluate
from app.modules.governance.templates import TEMPLATES
from app.modules.identity.deps import Actor, require
from app.modules.identity.permissions import Permission, allows

logger = get_logger(__name__)

router = APIRouter(prefix="/api/v1/policies", tags=["policies"])

# The ceiling on rows a preview reads. An unbounded preview is a table scan
# anyone with the policy editor can trigger from a text box.
_PREVIEW_LIMIT = 5000

Note = Annotated[str, Field(default="", max_length=500)]
# Where a request was made from, when it was made inside an application.
FromApplication = Annotated[uuid.UUID | None, Query()]


class PolicyIn(BaseModel):
    # An unknown field is refused rather than ignored, so a client still
    # sending `mode: enforce` learns that path is gone.
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    display_name: str = Field(min_length=1, max_length=200)
    definition: PolicyDefinition
    # Into enforce only by approval.
    mode: Literal["draft", "shadow"] = "shadow"
    # Null scopes the policy to the whole organisation.
    application_id: uuid.UUID | None = None
    locked: bool = False
    note: Note = ""


class PolicyPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # The revision the editor opened. A save made against an older one is
    # refused, so two editors never overwrite each other unseen.
    version: int = Field(ge=1, le=2_147_483_647)
    display_name: str | None = Field(default=None, min_length=1, max_length=200)
    definition: PolicyDefinition | None = None
    locked: bool | None = None
    note: Note = ""


class StateIn(BaseModel):
    model_config = {"extra": "forbid"}

    to: Literal["draft", "shadow"]
    note: Note = ""


class NoteIn(BaseModel):
    model_config = {"extra": "forbid"}

    note: Note = ""


class ApproveIn(NoteIn):
    # The revision the approver read: approval is for that revision only.
    version: int = Field(ge=1, le=2_147_483_647)


class PolicyOut(BaseModel):
    id: str
    name: str
    display_name: str
    mode: str
    version: int
    application_id: str | None
    locked: bool
    definition: dict[str, Any]
    author_id: str | None
    author: str | None
    # The revision acting on calls, if any, and who approved it.
    enforced_version: int | None
    approved_by: str | None
    approved_at: str | None
    requested_by: str | None
    requested_at: str | None
    # Whether the enforcing revision was approved by its own author while they
    # were the only Owner or Admin.
    approved_single: bool
    # For the signed-in member: may they approve now, and if not, why not; and
    # whether approving now would be as the single approver.
    can_approve: bool
    approval_blocker: str | None
    approves_as_single: bool
    # Applications where a topic rule can never match: no topics in scope, so
    # the topic check is off there. Approval stays possible.
    topics_missing: list[dict[str, str]]
    created_at: str
    updated_at: str


class RevisionOut(BaseModel):
    version: int
    mode: str
    note: str
    author: str | None
    approved_by: str | None
    approved_at: str | None
    approval_note: str
    single_approver: bool
    enforcing: bool
    created_at: str
    definition: dict[str, Any]


def _state(policy: Policy) -> dict[str, Any]:
    return {
        "display_name": policy.display_name,
        "mode": policy.mode,
        "locked": policy.locked,
        "version": policy.version,
        "enforced_version": policy.enforced_version,
        "definition": policy.definition,
    }


async def _names(session: AsyncSession, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    rows = await session.execute(select(Member.id, Member.username).where(Member.id.in_(wanted)))
    return {row.id: row.username for row in rows}


async def _approvers(session: AsyncSession, actor: Actor) -> int:
    """Active Admins and Owners in the organisation."""
    approvers = [r for r in ("owner", "admin") if allows(r, Permission.POLICIES_APPROVE)]
    query = (
        select(func.count())
        .select_from(Member)
        .where(
            Member.organization_id == actor.organization_id,
            Member.role.in_(approvers),
            Member.status == "active",
        )
    )
    return int((await session.execute(query)).scalar_one())


async def _single_approver(session: AsyncSession, actor: Actor, policy: Policy) -> bool:
    """The author is the organisation's only active Owner or Admin: four-eyes
    cannot apply, so they may approve their own revision, marked as such. A
    second Owner or Admin joining ends it for every approval after."""
    return (
        policy.author_id == actor.member.id
        and allows(actor.member.role, Permission.POLICIES_APPROVE)
        and await _approvers(session, actor) == 1
    )


async def _blocker(session: AsyncSession, actor: Actor, policy: Policy) -> str | None:
    """Why the signed-in member cannot approve this policy now, or None if they can."""
    if policy.mode != MODE_AWAITING:
        return "Nothing is waiting for approval."
    if not allows(actor.member.role, Permission.POLICIES_APPROVE):
        return "Only an Admin or Owner can approve."
    if policy.author_id == actor.member.id and not await _single_approver(session, actor, policy):
        return "You wrote this revision; another Admin or Owner must approve it."
    return None


def _reads_topics(definition: dict[str, Any]) -> bool:
    return any(
        str((rule.get("when") or {}).get("signal") or "").startswith("topic.")
        for rule in definition.get("rules") or []
    )


async def _topics_missing(session: AsyncSession, policy: Policy) -> list[dict[str, str]]:
    if not _reads_topics(policy.definition):
        return []
    where = [
        Application.organization_id == policy.organization_id,
        func.cardinality(Application.topic_scope) == 0,
    ]
    if policy.application_id is not None:
        where.append(Application.id == policy.application_id)
    rows = await session.execute(
        select(Application.id, Application.name).where(*where).order_by(Application.name)
    )
    return [{"application_id": str(i), "name": n} for i, n in rows.tuples()]


async def _out(session: AsyncSession, actor: Actor, policy: Policy) -> PolicyOut:
    approved = None
    if policy.enforced_version is not None:
        approved = (
            await session.execute(
                select(PolicyRevision).where(
                    PolicyRevision.policy_id == policy.id,
                    PolicyRevision.version == policy.enforced_version,
                )
            )
        ).scalar_one_or_none()
    names = await _names(
        session,
        {policy.author_id, policy.requested_by, approved.approved_by if approved else None},
    )
    blocker = await _blocker(session, actor, policy)
    return PolicyOut(
        id=str(policy.id),
        name=policy.name,
        display_name=policy.display_name,
        mode=policy.mode,
        version=policy.version,
        application_id=str(policy.application_id) if policy.application_id else None,
        locked=policy.locked,
        definition=policy.definition,
        author_id=str(policy.author_id) if policy.author_id else None,
        author=names.get(policy.author_id) if policy.author_id else None,
        enforced_version=policy.enforced_version,
        approved_by=names.get(approved.approved_by) if approved and approved.approved_by else None,
        approved_at=approved.approved_at.isoformat() if approved and approved.approved_at else None,
        approved_single=bool(approved and approved.single_approver),
        requested_by=names.get(policy.requested_by) if policy.requested_by else None,
        requested_at=policy.requested_at.isoformat() if policy.requested_at else None,
        can_approve=blocker is None,
        approval_blocker=blocker,
        approves_as_single=blocker is None and await _single_approver(session, actor, policy),
        topics_missing=await _topics_missing(session, policy),
        created_at=policy.created_at.isoformat(),
        updated_at=policy.updated_at.isoformat(),
    )


async def _application(session: AsyncSession, actor: Actor, application_id: uuid.UUID) -> None:
    found = (
        await session.execute(
            select(Application.id).where(
                Application.id == application_id,
                Application.organization_id == actor.organization_id,
            )
        )
    ).scalar_one_or_none()
    if found is None:
        raise NotFound("No such application.", param="application_id")


async def _get(
    session: AsyncSession, actor: Actor, policy_id: uuid.UUID, *, lock: bool = False
) -> Policy:
    query = select(Policy).where(
        Policy.id == policy_id, Policy.organization_id == actor.organization_id
    )
    if lock:
        # Saves and state changes on one policy run one at a time, so an approval
        # always acts on the revision it checked.
        query = query.with_for_update(key_share=True).execution_options(populate_existing=True)
    policy = (await session.execute(query)).scalar_one_or_none()
    if policy is None:
        raise NotFound("No such policy.")
    return policy


def _guard_lock(actor: Actor, policy: Policy, from_application: uuid.UUID | None) -> None:
    if not policy.locked:
        return
    if from_application is not None:
        raise Forbidden(
            "This organisation policy is locked: change it from Organisation policies, "
            "not from an application."
        )
    if not allows(actor.member.role, Permission.POLICIES_APPROVE):
        raise Forbidden("Only an Admin or Owner can change a locked organisation policy.")


def _revision(policy: Policy, actor: Actor, note: str) -> PolicyRevision:
    return PolicyRevision(
        organization_id=policy.organization_id,
        policy_id=policy.id,
        version=policy.version,
        mode=policy.mode,
        definition=policy.definition,
        note=note,
        author_id=actor.member.id,
    )


def _audit(
    session: AsyncSession,
    request: Request,
    actor: Actor,
    policy: Policy,
    action: str,
    before: dict[str, Any] | None,
    note: str = "",
    extra: dict[str, Any] | None = None,
) -> None:
    after = {"name": policy.name, **_state(policy), **(extra or {})}
    if note:
        after["note"] = note
    record(
        session,
        organization_id=actor.organization_id,
        member_id=actor.member.id,
        action=action,
        target_type="policy",
        target_id=policy.id,
        before=before,
        after=after,
        ip=client_ip(request),
    )


async def _flushed(session: AsyncSession, policy: Policy) -> None:
    await session.flush()
    # `updated_at` is computed by the database, so it is expired after the
    # UPDATE; reading it lazily would raise MissingGreenlet.
    await session.refresh(policy)


@router.get("", response_model=list[PolicyOut], summary="Policies")
async def list_policies(
    actor: Annotated[Actor, require(Permission.POLICIES_READ)],
    session: SessionDep,
    application_id: uuid.UUID | None = None,
    organisation_only: bool = False,
) -> list[PolicyOut]:
    """With an application, the organisation's policies plus that application's;
    with `organisation_only`, the organisation-wide ones; else every policy."""
    scope = [Policy.organization_id == actor.organization_id]
    if application_id is not None:
        await _application(session, actor, application_id)
        scope.append(or_(Policy.application_id.is_(None), Policy.application_id == application_id))
    elif organisation_only:
        scope.append(Policy.application_id.is_(None))
    rows = (
        (await session.execute(select(Policy).where(*scope).order_by(Policy.created_at)))
        .scalars()
        .all()
    )
    return [await _out(session, actor, p) for p in rows]


@router.get("/templates", summary="Starter policies")
async def templates(
    _actor: Annotated[Actor, require(Permission.POLICIES_READ)],
) -> list[dict[str, Any]]:
    return TEMPLATES


@router.post("", response_model=PolicyOut, status_code=201, summary="Create a policy")
async def create_policy(
    body: PolicyIn,
    request: Request,
    actor: Annotated[Actor, require(Permission.POLICIES_WRITE)],
    session: SessionDep,
) -> PolicyOut:
    if body.application_id is not None:
        await _application(session, actor, body.application_id)
        if body.locked:
            raise BadRequest("Only an organisation-wide policy can be locked.", param="locked")
    if body.locked and not allows(actor.member.role, Permission.POLICIES_APPROVE):
        raise Forbidden("Only an Admin or Owner can lock an organisation policy.", param="locked")

    clash = (
        await session.execute(
            select(Policy.id).where(
                Policy.organization_id == actor.organization_id, Policy.name == body.name
            )
        )
    ).scalar_one_or_none()
    if clash is not None:
        raise Conflict(f"A policy named {body.name!r} already exists.", param="name")

    policy = Policy(
        organization_id=actor.organization_id,
        application_id=body.application_id,
        name=body.name,
        display_name=body.display_name,
        mode=body.mode,
        definition=body.definition.model_dump(mode="json"),
        version=1,
        locked=body.locked,
        author_id=actor.member.id,
    )
    session.add(policy)
    await session.flush()
    session.add(_revision(policy, actor, body.note or "created"))
    await _flushed(session, policy)
    _audit(session, request, actor, policy, "policy.created", None, body.note)
    return await _out(session, actor, policy)


# `:uuid` so /templates and /preview are never read as a policy id.
@router.get("/{policy_id:uuid}", response_model=PolicyOut, summary="One policy")
async def get_policy(
    policy_id: uuid.UUID,
    actor: Annotated[Actor, require(Permission.POLICIES_READ)],
    session: SessionDep,
) -> PolicyOut:
    return await _out(session, actor, await _get(session, actor, policy_id))


@router.patch("/{policy_id:uuid}", response_model=PolicyOut, summary="Save a new revision")
async def update_policy(
    policy_id: uuid.UUID,
    body: PolicyPatch,
    request: Request,
    actor: Annotated[Actor, require(Permission.POLICIES_WRITE)],
    session: SessionDep,
    from_application: FromApplication = None,
) -> PolicyOut:
    """Every change is a new revision. One saved on an enforcing policy starts
    in shadow while the approved revision keeps enforcing."""
    policy = await _get(session, actor, policy_id, lock=True)
    _guard_lock(actor, policy, from_application)
    if body.version != policy.version:
        raise Conflict(
            f"Someone saved version {policy.version} of this policy after you opened "
            f"version {body.version}. Your changes were not saved: load the latest version, "
            "then make them again."
        )
    if body.locked is not None and body.locked != policy.locked:
        if policy.application_id is not None:
            raise BadRequest("Only an organisation-wide policy can be locked.", param="locked")
        if not allows(actor.member.role, Permission.POLICIES_APPROVE):
            raise Forbidden("Only an Admin or Owner can lock or unlock a policy.", param="locked")
    before = _state(policy)

    if body.display_name is not None:
        policy.display_name = body.display_name
    if body.locked is not None:
        policy.locked = body.locked
    definition = body.definition.model_dump(mode="json") if body.definition else None
    if definition is not None and definition != policy.definition:
        policy.definition = definition
        policy.version += 1
        policy.author_id = actor.member.id
        # A changed rule set has not been approved, whatever came before.
        policy.mode = {
            MODE_ENFORCE: MODE_SHADOW,
            MODE_AWAITING: MODE_SHADOW,
            MODE_OFF: MODE_DRAFT,
        }.get(policy.mode, policy.mode)
        policy.requested_by = None
        policy.requested_at = None
        session.add(_revision(policy, actor, body.note))

    if _state(policy) == before:
        return await _out(session, actor, policy)
    await _flushed(session, policy)
    _audit(session, request, actor, policy, "policy.updated", before, body.note)
    return await _out(session, actor, policy)


@router.post("/{policy_id:uuid}/state", response_model=PolicyOut, summary="Move to draft or shadow")
async def move(
    policy_id: uuid.UUID,
    body: StateIn,
    request: Request,
    actor: Annotated[Actor, require(Permission.POLICIES_WRITE)],
    session: SessionDep,
    from_application: FromApplication = None,
) -> PolicyOut:
    """For the latest revision only. It never touches an approved revision:
    leaving enforce is turning the policy off, which is an Admin's or Owner's."""
    policy = await _get(session, actor, policy_id, lock=True)
    _guard_lock(actor, policy, from_application)
    if policy.mode == MODE_ENFORCE:
        raise Conflict("This revision is enforcing. Turn the policy off, or save a new revision.")
    if policy.mode == MODE_OFF and not allows(actor.member.role, Permission.POLICIES_APPROVE):
        raise Forbidden("Only an Admin or Owner can bring a policy back from off.")
    before = _state(policy)
    policy.mode = body.to
    policy.requested_by = None
    policy.requested_at = None
    await _flushed(session, policy)
    _audit(session, request, actor, policy, f"policy.moved_to_{body.to}", before, body.note)
    return await _out(session, actor, policy)


@router.post(
    "/{policy_id:uuid}/request-approval", response_model=PolicyOut, summary="Ask for approval"
)
async def request_approval(
    policy_id: uuid.UUID,
    body: NoteIn,
    request: Request,
    actor: Annotated[Actor, require(Permission.POLICIES_WRITE)],
    session: SessionDep,
    from_application: FromApplication = None,
) -> PolicyOut:
    policy = await _get(session, actor, policy_id, lock=True)
    _guard_lock(actor, policy, from_application)
    if policy.mode not in (MODE_DRAFT, MODE_SHADOW):
        raise Conflict(f"A policy in {policy.mode} cannot be sent for approval.")
    before = _state(policy)
    policy.mode = MODE_AWAITING
    policy.requested_by = actor.member.id
    policy.requested_at = datetime.now(UTC)
    await _flushed(session, policy)
    _audit(session, request, actor, policy, "policy.approval_requested", before, body.note)
    return await _out(session, actor, policy)


@router.post("/{policy_id:uuid}/approve", response_model=PolicyOut, summary="Approve to enforce")
async def approve(
    policy_id: uuid.UUID,
    body: ApproveIn,
    request: Request,
    actor: Annotated[Actor, require(Permission.POLICIES_APPROVE)],
    session: SessionDep,
    from_application: FromApplication = None,
) -> PolicyOut:
    """The only way into enforce, and never by the revision's own author unless
    they are the organisation's only Owner or Admin, which the record marks."""
    policy = await _get(session, actor, policy_id, lock=True)
    _guard_lock(actor, policy, from_application)
    if body.version != policy.version:
        raise Conflict(
            "This policy changed since you opened it. Review the current revision before approving."
        )
    blocker = await _blocker(session, actor, policy)
    if blocker is not None:
        if policy.mode != MODE_AWAITING:
            raise Conflict(blocker)
        raise Forbidden(blocker)
    before = _state(policy)
    revision = (
        await session.execute(
            select(PolicyRevision).where(
                PolicyRevision.policy_id == policy.id, PolicyRevision.version == policy.version
            )
        )
    ).scalar_one()
    now = datetime.now(UTC)
    single = await _single_approver(session, actor, policy)
    revision.approved_by = actor.member.id
    revision.approved_at = now
    revision.approval_note = body.note
    revision.single_approver = single
    policy.mode = MODE_ENFORCE
    policy.enforced_version = policy.version
    policy.enforced_definition = policy.definition
    policy.approved_by = actor.member.id
    policy.approved_at = now
    await _flushed(session, policy)
    _audit(
        session,
        request,
        actor,
        policy,
        "policy.approved",
        before,
        body.note,
        extra={"single_approver": True} if single else None,
    )
    return await _out(session, actor, policy)


@router.post("/{policy_id:uuid}/off", response_model=PolicyOut, summary="Turn off")
async def turn_off(
    policy_id: uuid.UUID,
    body: NoteIn,
    request: Request,
    actor: Annotated[Actor, require(Permission.POLICIES_APPROVE)],
    session: SessionDep,
    from_application: FromApplication = None,
) -> PolicyOut:
    """No effect on calls from now on; every revision stays in the history."""
    policy = await _get(session, actor, policy_id, lock=True)
    _guard_lock(actor, policy, from_application)
    before = _state(policy)
    policy.mode = MODE_OFF
    policy.enforced_version = None
    policy.enforced_definition = None
    policy.requested_by = None
    policy.requested_at = None
    await _flushed(session, policy)
    _audit(session, request, actor, policy, "policy.turned_off", before, body.note)
    return await _out(session, actor, policy)


@router.post(
    "/{policy_id:uuid}/revisions/{version}/restore",
    response_model=PolicyOut,
    summary="Restore a revision",
)
async def restore(
    policy_id: uuid.UUID,
    version: Annotated[int, Path(ge=1, le=2_147_483_647)],
    body: NoteIn,
    request: Request,
    actor: Annotated[Actor, require(Permission.POLICIES_WRITE)],
    session: SessionDep,
    from_application: FromApplication = None,
) -> PolicyOut:
    """A new revision with an old one's rules. It starts in shadow and must be
    approved again; an approved revision already enforcing keeps enforcing."""
    policy = await _get(session, actor, policy_id, lock=True)
    _guard_lock(actor, policy, from_application)
    old = (
        await session.execute(
            select(PolicyRevision).where(
                PolicyRevision.policy_id == policy.id, PolicyRevision.version == version
            )
        )
    ).scalar_one_or_none()
    if old is None:
        raise NotFound("No such revision.")
    before = _state(policy)
    policy.definition = old.definition
    policy.version += 1
    policy.author_id = actor.member.id
    policy.mode = MODE_SHADOW
    policy.requested_by = None
    policy.requested_at = None
    session.add(_revision(policy, actor, body.note or f"restored from version {version}"))
    await _flushed(session, policy)
    _audit(session, request, actor, policy, "policy.restored", before, body.note)
    return await _out(session, actor, policy)


@router.delete("/{policy_id:uuid}", status_code=204, summary="Delete a policy")
async def delete_policy(
    policy_id: uuid.UUID,
    request: Request,
    actor: Annotated[Actor, require(Permission.POLICIES_APPROVE)],
    session: SessionDep,
    from_application: FromApplication = None,
) -> None:
    """Admin or Owner, like turning one off: deleting removes protection too."""
    policy = await _get(session, actor, policy_id, lock=True)
    _guard_lock(actor, policy, from_application)
    _audit(session, request, actor, policy, "policy.deleted", _state(policy))
    await session.delete(policy)


@router.get(
    "/{policy_id:uuid}/revisions", response_model=list[RevisionOut], summary="Policy history"
)
async def revisions(
    policy_id: uuid.UUID,
    actor: Annotated[Actor, require(Permission.POLICIES_READ)],
    session: SessionDep,
) -> list[RevisionOut]:
    policy = await _get(session, actor, policy_id)
    rows = (
        (
            await session.execute(
                select(PolicyRevision)
                .where(
                    PolicyRevision.policy_id == policy_id,
                    PolicyRevision.organization_id == actor.organization_id,
                )
                .order_by(PolicyRevision.version.desc())
            )
        )
        .scalars()
        .all()
    )
    names = await _names(session, {r.author_id for r in rows} | {r.approved_by for r in rows})
    return [
        RevisionOut(
            version=r.version,
            mode=r.mode,
            note=r.note,
            author=names.get(r.author_id) if r.author_id else None,
            approved_by=names.get(r.approved_by) if r.approved_by else None,
            approved_at=r.approved_at.isoformat() if r.approved_at else None,
            approval_note=r.approval_note,
            single_approver=r.single_approver,
            enforcing=r.version == policy.enforced_version,
            created_at=r.created_at.isoformat(),
            definition=r.definition,
        )
        for r in rows
    ]


# ---------------------------------------------------------------------------
# preview
# ---------------------------------------------------------------------------


class PreviewRequest(BaseModel):
    model_config = {"extra": "forbid"}

    definition: PolicyDefinition
    days: int = Field(default=30, ge=1, le=90)
    # Null replays against every application in the organisation.
    application_id: uuid.UUID | None = None


class RuleImpact(BaseModel):
    rule_id: str
    action: str
    calls: int
    share: float


class PreviewResponse(BaseModel):
    examined: int
    window_days: int
    truncated: bool
    would_block: int
    would_flag: int
    unaffected: int
    by_rule: list[RuleImpact]
    samples: list[dict[str, Any]]


@router.post("/preview", response_model=PreviewResponse, summary="Replay a policy against traffic")
async def preview(
    body: PreviewRequest,
    actor: Annotated[Actor, require(Permission.POLICIES_WRITE)],
    session: SessionDep,
) -> PreviewResponse:
    """What this definition would have done to calls that already happened.

    Runs on stored findings and metrics, not on text, which is never stored.
    """
    since = datetime.now(UTC) - timedelta(days=body.days)
    scope = [
        CallRecord.organization_id == actor.organization_id,
        CallRecord.created_at >= since,
        CallRecord.is_test.is_(False),
    ]
    if body.application_id is not None:
        await _application(session, actor, body.application_id)
        scope.append(CallRecord.application_id == body.application_id)

    rows = (
        (
            await session.execute(
                select(CallRecord)
                .where(*scope)
                .order_by(CallRecord.created_at.desc())
                .limit(_PREVIEW_LIMIT + 1)
            )
        )
        .scalars()
        .all()
    )
    truncated = len(rows) > _PREVIEW_LIMIT
    rows = rows[:_PREVIEW_LIMIT]

    per_rule: dict[str, int] = {}
    actions = {rule.id: rule.action for rule in body.definition.rules}
    blocked = flagged = 0
    samples: list[dict[str, Any]] = []

    for row in rows:
        decision = evaluate(
            body.definition,
            findings=(row.signals or {}).get("findings") or {},
            metrics={
                "risk_score": float(row.risk_score),
                "cost_usd": float(row.cost_usd),
                "tokens_in": float(row.tokens_in),
                "tokens_out": float(row.tokens_out),
                "latency_ms": float(row.latency_ms),
            },
            phase=Phase.RESPONSE,
        )
        if not decision.matched:
            continue
        for rule_id in decision.matched:
            per_rule[rule_id] = per_rule.get(rule_id, 0) + 1
        if decision.outcome == Outcome.BLOCKED:
            blocked += 1
        else:
            flagged += 1
        if len(samples) < 10:
            samples.append(
                {
                    "call_id": str(row.call_id),
                    "application_id": str(row.application_id),
                    "created_at": row.created_at.isoformat(),
                    "model": row.model,
                    "matched": decision.matched,
                    "outcome": decision.outcome,
                }
            )

    examined = len(rows)
    return PreviewResponse(
        examined=examined,
        window_days=body.days,
        truncated=truncated,
        would_block=blocked,
        would_flag=flagged,
        unaffected=examined - blocked - flagged,
        by_rule=[
            RuleImpact(
                rule_id=rule_id,
                action=actions.get(rule_id, "flag"),
                calls=count,
                share=round(count / examined, 4) if examined else 0.0,
            )
            for rule_id, count in sorted(per_rule.items(), key=lambda kv: -kv[1])
        ],
        samples=samples,
    )


@router.get("/{policy_id:uuid}/impact", summary="What this policy has been doing")
async def impact(
    policy_id: uuid.UUID,
    actor: Annotated[Actor, require(Permission.POLICIES_READ)],
    session: SessionDep,
    days: Annotated[int, Query(ge=1, le=90)] = 30,
) -> dict[str, Any]:
    """The shadow record: what the policy decided on live traffic as it ran."""
    policy = await _get(session, actor, policy_id)
    since = datetime.now(UTC) - timedelta(days=days)

    rows = (
        await session.execute(
            select(CallRecord.shadow_outcome, CallRecord.call_id, CallRecord.created_at)
            .where(
                CallRecord.organization_id == actor.organization_id,
                CallRecord.policy_id == policy.id,
                CallRecord.created_at >= since,
                CallRecord.is_test.is_(False),
            )
            .order_by(CallRecord.created_at.desc())
            .limit(_PREVIEW_LIMIT)
        )
    ).all()

    counts: dict[str, int] = {}
    for row in rows:
        key = row.shadow_outcome or Outcome.ALLOWED
        counts[key] = counts.get(key, 0) + 1

    return {
        "policy": {"id": str(policy.id), "name": policy.name, "mode": policy.mode},
        "window_days": days,
        "decisions": counts,
        "enforcing": policy.mode == MODE_ENFORCE,
        "recent": [
            {"call_id": str(r.call_id), "at": r.created_at.isoformat(), "outcome": r.shadow_outcome}
            for r in rows[:10]
        ],
    }
