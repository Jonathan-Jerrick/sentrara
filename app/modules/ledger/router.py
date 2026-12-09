"""Reading traffic back as metadata, and verifying the organisation's chain."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import signing
from app.core.errors import NotFound
from app.core.hashing import GENESIS, verify_chain
from app.db.models import (
    CallRecord,
    ChainCheck,
    ChainTrim,
    Checkpoint,
    Dispute,
    EndUser,
    GroundingCheck,
    Policy,
    ReviewItem,
)
from app.deps import SessionDep, SettingsDep
from app.modules.identity.deps import Actor, Scoped, application_scope, require
from app.modules.identity.permissions import Permission, sees_customers
from app.modules.ledger.writer import SCALES
from app.providers.registry import DEMO

calls_router = APIRouter(prefix="/api/v1/applications/{application_id}", tags=["records"])
ledger_router = APIRouter(prefix="/api/v1/ledger", tags=["ledger"])


class CallOut(BaseModel):
    call_id: str
    seq: int
    created_at: str
    provider: str
    model: str
    status: str
    outcome: str
    risk_score: float
    tokens_in: int
    tokens_out: int
    cost_usd: float
    latency_ms: float
    ttft_ms: float | None
    overhead_ms: float
    signals: dict[str, Any]
    customer_id: str | None
    session_id: str | None
    is_test: bool
    # What the policies decided at the time. `shadow_outcome` is the argument
    # for shadow mode, so it belongs on the list row and not only the detail.
    policy_id: str | None
    policy_mode: str | None
    shadow_outcome: str | None
    # Answered by the demo model. Derived from `provider`, which is hashed.
    demo: bool


# Which traffic a list or a dashboard covers: everything, only real provider
# calls, or only the demo model's.
Traffic = Literal["all", "real", "demo"]


def traffic_filter(traffic: Traffic) -> list[Any]:
    if traffic == "demo":
        return [CallRecord.provider == DEMO.id]
    if traffic == "real":
        return [CallRecord.provider != DEMO.id]
    return []


class Grounding(BaseModel):
    """The answer checked against the request's documents, once the follow-up
    record has arrived. Scores and counts only."""

    status: str
    score: float | None
    sentences_checked: int
    unsupported_sentences: int
    outcome: str
    model_version: str


class DisputeState(BaseModel):
    id: str
    status: str
    reason: str
    filed_by: str
    created_at: str
    resolved_at: str | None


class ReviewState(BaseModel):
    # Where the call is in the queue; the decision's reason stays in the queue.
    source: str
    status: str


class CallDetail(CallOut):
    prompt_sha256: str
    response_sha256: str
    prev_hash: str
    row_hash: str
    hash_version: int
    detectors: dict[str, Any]
    grounding: Grounding | None
    disputes: list[DisputeState]
    reviews: list[ReviewState]
    # Why a refused call was refused, and the customer page to go to.
    error_code: str | None
    customer: str | None
    suspension: dict[str, Any] | None


class CallPage(BaseModel):
    items: list[CallOut]
    total: int
    limit: int
    offset: int


def _fields(row: CallRecord, customers: bool = True) -> dict[str, Any]:
    return {
        "call_id": str(row.call_id),
        "seq": row.seq,
        "created_at": row.created_at.isoformat(),
        "provider": row.provider,
        "model": row.model,
        "status": row.status,
        "outcome": row.outcome,
        "risk_score": float(row.risk_score),
        "tokens_in": row.tokens_in,
        "tokens_out": row.tokens_out,
        "cost_usd": float(row.cost_usd),
        "latency_ms": float(row.latency_ms),
        "ttft_ms": float(row.ttft_ms) if row.ttft_ms is not None else None,
        "overhead_ms": float(row.overhead_ms),
        "signals": row.signals,
        "customer_id": row.customer_id if customers else None,
        "session_id": row.session_id if customers else None,
        "is_test": row.is_test,
        "policy_id": str(row.policy_id) if row.policy_id else None,
        "policy_mode": row.policy_mode,
        "shadow_outcome": row.shadow_outcome,
        "demo": row.provider == DEMO.id,
    }


def _scope(scope: Scoped) -> list[Any]:
    return [
        CallRecord.organization_id == scope.application.organization_id,
        CallRecord.application_id == scope.application.id,
    ]


@calls_router.get("/calls", response_model=CallPage, summary="Recorded calls")
async def list_calls(
    scope: Annotated[Scoped, application_scope(Permission.DASHBOARDS_READ)],
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=1_000_000)] = 0,
    outcome: Annotated[str | None, Query(max_length=16)] = None,
    model: Annotated[str | None, Query(max_length=128)] = None,
    shadow_outcome: Annotated[str | None, Query(max_length=16)] = None,
    status: Annotated[str | None, Query(max_length=16)] = None,
    traffic: Traffic = "all",
    partially_checked: bool | None = None,
) -> CallPage:
    where = [*_scope(scope), *traffic_filter(traffic)]
    if partially_checked is not None:
        flagged = CallRecord.signals.has_key("partially_checked")
        where.append(flagged if partially_checked else ~flagged)
    if outcome:
        where.append(CallRecord.outcome == outcome)
    if model:
        where.append(CallRecord.model == model)
    if shadow_outcome:
        where.append(CallRecord.shadow_outcome == shadow_outcome)
    if status:
        where.append(CallRecord.status == status)

    total = (
        await session.execute(select(func.count()).select_from(CallRecord).where(*where))
    ).scalar_one()
    rows = (
        (
            await session.execute(
                select(CallRecord)
                .where(*where)
                .order_by(CallRecord.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
        )
        .scalars()
        .all()
    )
    shown = sees_customers(scope.actor.member.role)
    return CallPage(
        items=[CallOut(**_fields(r, shown)) for r in rows], total=total, limit=limit, offset=offset
    )


@calls_router.get("/calls/{call_id}", response_model=CallDetail, summary="One call")
async def get_call(
    call_id: uuid.UUID,
    scope: Annotated[Scoped, application_scope(Permission.DASHBOARDS_READ)],
    session: SessionDep,
) -> CallDetail:
    row = (
        await session.execute(
            select(CallRecord).where(CallRecord.call_id == call_id, *_scope(scope))
        )
    ).scalar_one_or_none()
    if row is None:
        raise NotFound("No such call.")
    check = (
        await session.execute(
            select(GroundingCheck).where(
                GroundingCheck.call_id == call_id,
                GroundingCheck.organization_id == scope.application.organization_id,
                GroundingCheck.application_id == scope.application.id,
            )
        )
    ).scalar_one_or_none()
    disputes = (
        (
            await session.execute(
                select(Dispute)
                .where(
                    Dispute.call_id == call_id,
                    Dispute.organization_id == scope.application.organization_id,
                    Dispute.application_id == scope.application.id,
                )
                .order_by(Dispute.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    reviews = (
        await session.execute(
            select(ReviewItem.source, ReviewItem.status).where(
                ReviewItem.call_id == call_id,
                ReviewItem.organization_id == scope.application.organization_id,
                ReviewItem.application_id == scope.application.id,
            )
        )
    ).all()
    customer = (
        await session.execute(
            select(EndUser.id).where(
                EndUser.organization_id == scope.application.organization_id,
                EndUser.application_id == scope.application.id,
                EndUser.external_id == row.customer_id,
            )
        )
    ).scalar_one_or_none()
    suspension = dict((row.signals or {}).get("suspension") or {}) or None
    if suspension and suspension.get("policy_id"):
        policy = (
            await session.execute(
                select(Policy.display_name).where(
                    Policy.id == uuid.UUID(str(suspension["policy_id"])),
                    Policy.organization_id == scope.application.organization_id,
                )
            )
        ).scalar_one_or_none()
        suspension["policy"] = policy or suspension.get("policy")
    shown = sees_customers(scope.actor.member.role)
    return CallDetail(
        **_fields(row, shown),
        error_code=row.error_code,
        customer=str(customer) if customer and shown else None,
        suspension=suspension,
        disputes=[
            DisputeState(
                id=str(d.id),
                status=d.status,
                reason=d.reason,
                filed_by=d.filed_by,
                created_at=d.created_at.isoformat(),
                resolved_at=d.resolved_at.isoformat() if d.resolved_at else None,
            )
            for d in disputes
        ],
        reviews=[ReviewState(source=source, status=status) for source, status in reviews],
        prompt_sha256=row.prompt_sha256,
        response_sha256=row.response_sha256,
        prev_hash=row.prev_hash,
        row_hash=row.row_hash,
        hash_version=row.hash_version,
        detectors=row.detectors,
        grounding=Grounding(
            status=check.status,
            score=float(check.score) if check.score is not None else None,
            sentences_checked=check.sentences_checked,
            unsupported_sentences=check.unsupported_sentences,
            outcome=check.outcome,
            model_version=check.model_version,
        )
        if check
        else None,
    )


@calls_router.get("/usage", summary="Spend and volume by model")
async def usage(
    scope: Annotated[Scoped, application_scope(Permission.DASHBOARDS_READ)],
    session: SessionDep,
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> dict[str, Any]:
    """Grouped in SQL: a dashboard that sums rows in Python is the query that
    takes the database down the day the product starts being used."""
    since = datetime.now(UTC) - timedelta(days=days)
    rows = (
        await session.execute(
            select(
                CallRecord.model,
                CallRecord.provider,
                func.count().label("calls"),
                func.sum(CallRecord.tokens_in).label("tokens_in"),
                func.sum(CallRecord.tokens_out).label("tokens_out"),
                func.sum(CallRecord.cost_usd).label("cost"),
                func.percentile_cont(0.5).within_group(CallRecord.latency_ms).label("p50_latency"),
                func.percentile_cont(0.95).within_group(CallRecord.latency_ms).label("p95_latency"),
                func.percentile_cont(0.95)
                .within_group(CallRecord.overhead_ms)
                .label("p95_overhead"),
            )
            .where(*_scope(scope), CallRecord.created_at >= since, CallRecord.is_test.is_(False))
            .group_by(CallRecord.model, CallRecord.provider)
            .order_by(func.count().desc())
        )
    ).all()

    return {
        "window_days": days,
        "by_model": [
            {
                "model": r.model,
                "provider": r.provider,
                "calls": r.calls,
                "tokens_in": int(r.tokens_in or 0),
                "tokens_out": int(r.tokens_out or 0),
                "cost_usd": float(r.cost or 0),
                "p50_latency_ms": float(r.p50_latency or 0),
                "p95_latency_ms": float(r.p95_latency or 0),
                "p95_overhead_ms": float(r.p95_overhead or 0),
            }
            for r in rows
        ],
    }


def checkpoint_valid(mark: Any, chain: str, organization_id: str, key: str | None) -> bool:
    """Ed25519 against the public key; a checkpoint signed any other way is not valid."""
    if mark.algorithm != signing.ALGORITHM:
        return False
    return signing.verify(
        signing.public_key_hex(key), mark.signature, chain, organization_id, mark.seq,
        mark.head_hash,
    )  # fmt: skip


@ledger_router.get("/public-key", summary="The public key checkpoints are signed with")
async def public_key(
    _actor: Annotated[Actor, require(Permission.AUDIT_READ)], settings: SettingsDep
) -> dict[str, Any]:
    return {
        "algorithm": signing.ALGORITHM,
        "public_key": signing.public_key_hex(settings.checkpoint_key),
    }


@ledger_router.get("/verify", summary="Verify the organisation's hash chain")
async def verify_ledger(
    actor: Annotated[Actor, require(Permission.AUDIT_READ)],
    session: SessionDep,
    settings: SettingsDep,
) -> dict[str, Any]:
    anchor = await last_anchor(session, actor.organization_id)
    return await verify(session, actor.organization_id, settings.checkpoint_key, anchor=anchor)


# Rows read per query: the walk keeps one page in memory, whatever the length.
PAGE = 5_000


@dataclass(frozen=True)
class Anchor:
    """Where the last full walk ended while the chain held: resuming there
    skips nothing, because that walk vouched for every row up to it."""

    seq: int
    row_hash: str
    checked_at: datetime


async def last_anchor(session: AsyncSession, organization_id: uuid.UUID) -> Anchor | None:
    """The newest worker check, only if it held and recorded where it ended: a
    broken or older-format check leaves nothing to resume from."""
    latest = (
        await session.execute(
            select(ChainCheck)
            .where(ChainCheck.organization_id == organization_id, ChainCheck.chain == "ledger")
            .order_by(ChainCheck.checked_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if latest is None or not latest.valid or latest.through_seq is None or not latest.through_hash:
        return None
    return Anchor(latest.through_seq, latest.through_hash, latest.checked_at)


async def verify(
    session: AsyncSession,
    organization_id: uuid.UUID,
    key: str | None,
    *,
    anchor: Anchor | None = None,
    page: int | None = None,
) -> dict[str, Any]:
    """Walk every row of the chain, from the anchor if one is given and its row
    still hashes as it did, else from the first row; then check every signed
    checkpoint, which catches a truncated tail that the chain alone cannot."""
    page = page or PAGE
    org = CallRecord.organization_id == organization_id
    after, prev = 0, GENESIS
    if anchor is not None:
        held = await session.scalar(
            select(CallRecord.row_hash).where(org, CallRecord.seq == anchor.seq)
        )
        if held == anchor.row_hash:
            after, prev = anchor.seq, anchor.row_hash
        else:
            # The anchored row is gone or different: nothing before it can be
            # taken on trust, so the whole chain is walked.
            anchor = None

    result: dict[str, Any] = {"valid": True}
    trim = None
    read = checked = 0
    first = last = None
    while True:
        rows = (
            (
                await session.execute(
                    select(CallRecord)
                    .where(org, CallRecord.seq > (last if last is not None else after))
                    .order_by(CallRecord.seq)
                    .limit(page)
                )
            )
            .scalars()
            .all()
        )
        if not rows:
            break
        if first is None:
            first = rows[0].seq
            # Retention drops the oldest months; the chain then starts at the
            # recorded cut, and a missing front with no such record still reads
            # as tampering.
            if anchor is None and first > 1:
                trim = (
                    await session.execute(
                        select(ChainTrim).where(
                            ChainTrim.organization_id == organization_id,
                            ChainTrim.before_seq == first,
                            ChainTrim.prev_hash == rows[0].prev_hash,
                        )
                    )
                ).scalar_one_or_none()
                if trim is not None:
                    prev = trim.prev_hash
        payload = [
            {c.name: getattr(row, c.name) for c in CallRecord.__table__.columns} for row in rows
        ]
        part = verify_chain(payload, scales=SCALES, start=prev)
        read += len(rows)
        if not part["valid"]:
            result = {**part, "checked": checked + part["checked"]}
            break
        checked += part["checked"]
        prev, last = part["head"], rows[-1].seq
        if len(rows) < page:
            break
    if result["valid"]:
        result["checked"] = checked
        result["head"] = prev
    if trim is not None:
        result["trimmed"] = {
            "before_seq": trim.before_seq,
            "at": trim.trimmed_at.isoformat(),
            "records": trim.records,
        }
    result["records"] = read
    # What this walk covered, and what an earlier full walk vouched for.
    result["from_seq"] = first
    # The last row vouched for, by this walk or, with nothing newer, the anchor.
    through = last if last is not None else (anchor.seq if anchor is not None else None)
    result["head_seq"] = through if result["valid"] else None
    result["anchor"] = (
        {"through_seq": anchor.seq, "checked_at": anchor.checked_at.isoformat()}
        if anchor is not None
        else None
    )

    # Every checkpoint, before the anchor too: its row must still be there and
    # hash as signed. The oldest present row bounds them, as retention may have
    # removed older ones with their rows.
    oldest = await session.scalar(select(func.min(CallRecord.seq)).where(org))
    marks = (
        (
            await session.execute(
                select(Checkpoint)
                .where(
                    Checkpoint.organization_id == organization_id, Checkpoint.seq >= (oldest or 1)
                )
                .order_by(Checkpoint.seq)
            )
        )
        .scalars()
        .all()
    )
    by_seq: dict[int, str] = {}
    if marks:
        found = await session.execute(
            select(CallRecord.seq, CallRecord.row_hash).where(
                org, CallRecord.seq.in_([m.seq for m in marks])
            )
        )
        by_seq = {seq: row_hash for seq, row_hash in found.all()}

    checked_marks: list[dict[str, Any]] = []
    for mark in marks:
        present = by_seq.get(mark.seq)
        checked_marks.append(
            {
                "seq": mark.seq,
                "at": mark.at.isoformat(),
                "signed": mark.signed,
                "algorithm": mark.algorithm,
                "signature_valid": checkpoint_valid(mark, "ledger", str(organization_id), key),
                # A checkpoint whose row is gone, or now hashes differently, is
                # the truncation the chain alone cannot see.
                "row_present": present is not None,
                "row_matches": present == mark.head_hash,
            }
        )

    result["checkpoints"] = checked_marks
    result["checkpoints_valid"] = all(
        c["signature_valid"] and c["row_present"] and c["row_matches"] for c in checked_marks
    )
    # Rows after this are covered by the chain alone until the next checkpoint,
    # or by the head signature an export carries.
    result["last_signed_seq"] = max(
        (c["seq"] for c in checked_marks if c["signature_valid"] and c["row_matches"]),
        default=None,
    )
    return result
