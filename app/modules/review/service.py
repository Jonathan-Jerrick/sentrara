"""Review items: where they come from, what they show, what they add up to.
An item never holds text; its evidence is read from the ledger when opened."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.db.models import (
    Application,
    CallRecord,
    Dispute,
    EndUser,
    GroundingCheck,
    Member,
    Policy,
    PolicyRevision,
    ReviewItem,
)
from app.db.session import session_scope
from app.modules.audit.events import record
from app.modules.customers import history
from app.modules.customers import service as customers
from app.modules.governance.engine import MODE_ENFORCE
from app.modules.governance.rules import HistoryCondition, Outcome, Rule
from app.modules.webhooks import service as webhooks
from app.providers.registry import DEMO

logger = get_logger(__name__)

PATTERN_DAYS = 30
# An overturned block or redaction is a measured false positive.
ACTED = (Outcome.BLOCKED, Outcome.REDACTED)


def detectors_that_found(detectors: dict[str, Any]) -> list[str]:
    """Detectors with at least one signal on either side of the call."""
    found = {
        name
        for side in (detectors or {}).values()
        if isinstance(side, dict)
        for name, result in side.items()
        if isinstance(result, dict) and result.get("signals")
    }
    return sorted(found)


def decided_by(signals: dict[str, Any]) -> tuple[int | None, list[str]]:
    decided = (signals or {}).get("decided_by") or {}
    version = decided.get("version")
    return (int(version) if version is not None else None), [
        str(rule) for rule in decided.get("rules") or []
    ]


def from_call(call: CallRecord, source: str, **extra: Any) -> dict[str, Any]:
    """The columns of a new item for this call, as the call was decided."""
    version, rules = decided_by(call.signals)
    return {
        "id": uuid.uuid4(),
        "organization_id": call.organization_id,
        "application_id": call.application_id,
        "call_id": call.call_id,
        "source": source,
        "customer_id": call.customer_id,
        "outcome_at_call": call.outcome,
        "is_test": call.is_test,
        "demo": call.provider == DEMO.id,
        "policy_id": call.policy_id,
        "policy_version": version,
        "rules": rules,
        "detectors": detectors_that_found(call.detectors),
        **extra,
    }


def _add_items(rows: list[dict[str, Any]]) -> Any:
    # A call is in the queue once per source while open; a redelivered record
    # or a second report is not a second item.
    return (
        insert(ReviewItem)
        .values(rows)
        .on_conflict_do_nothing(
            index_elements=["call_id", "source"], index_where=text("status = 'open'")
        )
    )


def capacity_only(signals: dict[str, Any]) -> bool:
    """Every enforcing rule that flagged the call matched only because a check
    did not finish. The call still shows as partially checked."""
    acting = [
        run
        for run in (signals.get("policies") or {}).values()
        if run.get("mode") == MODE_ENFORCE and run.get("outcome") not in (None, Outcome.ALLOWED)
    ]
    return bool(acting) and all(run.get("partial_only") for run in acting)


async def record_flags(
    session: AsyncSession,
    payloads: list[dict[str, Any]],
    *,
    accepted: set[uuid.UUID],
    checks: list[dict[str, Any]],
) -> int:
    """Queue the calls an enforcing rule flagged, from the records just written
    and from groundedness results. In a savepoint, like the other derived rows:
    the queue can be rebuilt from the ledger, the ledger cannot."""
    wanted: set[uuid.UUID] = set()
    for payload in payloads:
        call_id = uuid.UUID(str(payload["call_id"]))
        signals = payload.get("signals") or {}
        if (
            call_id in accepted
            and payload.get("outcome") == Outcome.FLAGGED
            and payload.get("policy_mode") == MODE_ENFORCE
            and signals.get("decided_by")
            and not capacity_only(signals)
        ):
            wanted.add(call_id)
    grounded = {
        uuid.UUID(str(check["call_id"]))
        for check in checks
        if check.get("outcome") == Outcome.FLAGGED and check.get("policy_id")
    }
    if not wanted and not grounded:
        return 0
    try:
        async with session.begin_nested():
            calls = (
                (
                    await session.execute(
                        select(CallRecord).where(CallRecord.call_id.in_(wanted | grounded))
                    )
                )
                .scalars()
                .all()
            )
            rows = []
            for call in calls:
                row = from_call(call, "flag")
                if call.call_id not in wanted:
                    # Flagged by a groundedness rule after the answer was sent.
                    policy = next(
                        c["policy_id"] for c in checks if str(c["call_id"]) == str(call.call_id)
                    )
                    row |= {
                        "outcome_at_call": Outcome.FLAGGED,
                        "policy_id": uuid.UUID(str(policy)),
                        "policy_version": None,
                        "rules": [],
                        "detectors": sorted({*row["detectors"], "groundedness"}),
                    }
                rows.append(row)
            if not rows:
                return 0
            result = await session.execute(_add_items(rows).returning(ReviewItem.id))
            return len(result.all())
    except Exception:
        logger.exception("could not queue flagged calls", extra={"count": len(wanted)})
        return 0


# ---------------------------------------------------------------------------
# proposed suspensions
# ---------------------------------------------------------------------------

SUSPENSION = "suspension"


async def propose(
    *,
    application: Application,
    customer: EndUser,
    policy: tuple[str, str],
    version: int | None,
    rule: Rule,
    call_id: uuid.UUID,
    counted: list[str],
    detectors: list[str],
    is_test: bool,
    demo: bool,
) -> tuple[uuid.UUID, bool]:
    """A suspend rule reached its count: open a proposal for a person to confirm,
    or add this block to the open one. In its own transaction, like a policy's
    suspension, so it holds when the call that caused it is refused and while
    the worker is down. Returns the item and whether it is new."""
    # A suspend rule on anything but history acts on one call: a count of one.
    when = rule.when
    counting = isinstance(when, HistoryCondition)
    at_least = when.at_least if isinstance(when, HistoryCondition) else 1
    within = when.within_hours if isinstance(when, HistoryCondition) else None
    outcome = when.outcome if isinstance(when, HistoryCondition) else Outcome.BLOCKED
    policy_id, policy_name = policy
    calls = list(dict.fromkeys([*counted, str(call_id)]))
    for attempt in range(2):
        try:
            async with session_scope() as own:
                existing = (
                    await own.execute(
                        select(ReviewItem)
                        .where(
                            ReviewItem.organization_id == application.organization_id,
                            ReviewItem.application_id == application.id,
                            ReviewItem.source == SUSPENSION,
                            ReviewItem.status == "open",
                            ReviewItem.customer_id == customer.external_id,
                            ReviewItem.policy_id == uuid.UUID(policy_id),
                        )
                        .with_for_update()
                    )
                ).scalar_one_or_none()
                if existing is not None:
                    held = list((existing.proposal or {}).get("calls") or [])
                    existing.proposal = {
                        **(existing.proposal or {}),
                        "calls": list(dict.fromkeys([*held, *calls])),
                    }
                    return existing.id, False
                item = ReviewItem(
                    id=uuid.uuid4(),
                    organization_id=application.organization_id,
                    application_id=application.id,
                    call_id=call_id,
                    source=SUSPENSION,
                    customer_id=customer.external_id,
                    outcome_at_call=Outcome.BLOCKED,
                    is_test=is_test,
                    demo=demo,
                    policy_id=uuid.UUID(policy_id),
                    policy_version=version,
                    rules=[rule.id],
                    detectors=detectors,
                    proposal={
                        "rule": rule.id,
                        "hours": rule.hours,
                        "outcome": outcome,
                        "at_least": at_least,
                        "within_hours": within,
                        "counting": counting,
                        "calls": calls,
                    },
                )
                own.add(item)
                await own.flush()
                record(
                    own,
                    organization_id=application.organization_id,
                    member_id=None,
                    action="customer.suspension_proposed",
                    target_type="end_user",
                    target_id=customer.id,
                    after={
                        "by_policy": policy_id,
                        "hours": rule.hours,
                        "blocks": len(calls),
                        "within_hours": within,
                        "review_item_id": str(item.id),
                    },
                )
                await webhooks.enqueue(
                    own,
                    organization_id=application.organization_id,
                    application_id=application.id,
                    kind="customer.suspension_proposed",
                    is_test=is_test,
                    data={
                        "customer_id": customer.external_id,
                        "call_id": str(call_id),
                        "reason_code": "policy",
                        "rule": policy_name,
                        "blocks": len(calls),
                        "within_hours": within,
                        "hours": rule.hours,
                    },
                )
                return item.id, True
        except IntegrityError:
            # Another block for the same customer opened it a moment ago.
            if attempt:
                raise
    raise AssertionError("unreachable")


async def proposed_calls(session: AsyncSession, item: ReviewItem) -> list[dict[str, Any]]:
    """The blocks behind a proposal as the ledger has them, oldest first; one the
    worker has not written yet says so."""
    ids = [uuid.UUID(c) for c in (item.proposal or {}).get("calls") or []]
    if not ids:
        return []
    rows = {
        call.call_id: call
        for call in (
            await session.execute(
                select(CallRecord).where(
                    CallRecord.organization_id == item.organization_id,
                    CallRecord.call_id.in_(ids),
                )
            )
        ).scalars()
    }
    overturned = {
        call_id
        for call_id in (
            await session.execute(
                select(ReviewItem.call_id).where(
                    ReviewItem.organization_id == item.organization_id,
                    ReviewItem.call_id.in_(ids),
                    ReviewItem.status == "overturned",
                )
            )
        ).scalars()
    }
    out = []
    for call_id in ids:
        call = rows.get(call_id)
        out.append(
            {
                "call_id": str(call_id),
                "written": call is not None,
                "created_at": call.created_at.isoformat() if call else None,
                "outcome": call.outcome if call else None,
                "overturned": call_id in overturned,
                "detectors": [
                    {"side": d["side"], "detector": d["detector"], "score": d["score"]}
                    for d in _detectors(call)
                    if d["signals"]
                ]
                if call
                else [],
                "findings": sorted((call.signals or {}).get("findings", {})) if call else [],
            }
        )
    return sorted(out, key=lambda c: c["created_at"] or "~")


async def _proposal_evidence(session: AsyncSession, item: ReviewItem) -> dict[str, Any]:
    """The rule's count, window and hours, the blocks, and the customer's
    internal id, which the confirm and dismiss routes take."""
    row = (
        await customer(session, item.organization_id, item.application_id, item.customer_id)
        if item.customer_id
        else None
    )
    return {
        **(item.proposal or {}),
        "customer": str(row.id) if row else None,
        "blocks": await proposed_calls(session, item),
    }


async def queue(session: AsyncSession, row: dict[str, Any]) -> uuid.UUID | None:
    """One item; None when the call already has an open one from this source."""
    result = await session.execute(_add_items([row]).returning(ReviewItem.id))
    return result.scalar_one_or_none()


# ---------------------------------------------------------------------------
# evidence
# ---------------------------------------------------------------------------


def _detectors(call: CallRecord) -> list[dict[str, Any]]:
    out = []
    for side, results in (call.detectors or {}).items():
        if not isinstance(results, dict):
            continue
        for name, result in sorted(results.items()):
            if not isinstance(result, dict):
                continue
            signals = result.get("signals") or {}
            out.append(
                {
                    "side": side,
                    "detector": name,
                    "score": max(signals.values(), default=0.0),
                    "signals": signals,
                    "degraded": bool(result.get("degraded")),
                    "reason": result.get("reason"),
                }
            )
    return out


async def customer_pattern(
    session: AsyncSession, item: ReviewItem, now: datetime
) -> dict[str, int] | None:
    if not item.customer_id:
        return None
    since = now - timedelta(days=PATTERN_DAYS)
    rows = await session.execute(
        select(CallRecord.outcome, func.count())
        .where(
            CallRecord.organization_id == item.organization_id,
            CallRecord.application_id == item.application_id,
            CallRecord.customer_id == item.customer_id,
            CallRecord.created_at >= since,
            CallRecord.outcome.in_((Outcome.BLOCKED, Outcome.FLAGGED)),
        )
        .group_by(CallRecord.outcome)
    )
    counts = {outcome: int(n) for outcome, n in rows.all()}
    disputes = (
        await session.execute(
            select(func.count())
            .select_from(Dispute)
            .where(
                Dispute.organization_id == item.organization_id,
                Dispute.application_id == item.application_id,
                Dispute.customer_id == item.customer_id,
                Dispute.created_at >= since,
            )
        )
    ).scalar_one()
    return {
        "days": PATTERN_DAYS,
        "blocked": counts.get(Outcome.BLOCKED, 0),
        "flagged": counts.get(Outcome.FLAGGED, 0),
        "disputes": int(disputes),
    }


async def evidence(session: AsyncSession, item: ReviewItem) -> dict[str, Any]:
    call = (
        await session.execute(
            select(CallRecord).where(
                CallRecord.call_id == item.call_id,
                CallRecord.organization_id == item.organization_id,
            )
        )
    ).scalar_one_or_none()
    check = (
        await session.execute(
            select(GroundingCheck).where(
                GroundingCheck.call_id == item.call_id,
                GroundingCheck.organization_id == item.organization_id,
            )
        )
    ).scalar_one_or_none()

    rule: dict[str, Any] | None = None
    if item.policy_id is not None:
        policy = (
            await session.execute(
                select(Policy).where(
                    Policy.id == item.policy_id, Policy.organization_id == item.organization_id
                )
            )
        ).scalar_one_or_none()
        revision = None
        if item.policy_version is not None:
            revision = (
                await session.execute(
                    select(PolicyRevision).where(
                        PolicyRevision.policy_id == item.policy_id,
                        PolicyRevision.version == item.policy_version,
                    )
                )
            ).scalar_one_or_none()
        definition = revision.definition if revision else {}
        matched = [r for r in definition.get("rules") or [] if r.get("id") in item.rules]
        # The company's own wording, shown to the customer; never what they wrote.
        message = next((r["customer_message"] for r in matched if r.get("customer_message")), None)
        rule = {
            "policy_id": str(item.policy_id),
            "policy": policy.display_name if policy else None,
            "version": item.policy_version,
            "rules": item.rules,
            "actions": sorted({str(r.get("action")) for r in matched}),
            "customer_message": message,
        }

    return {
        "call": {
            "created_at": call.created_at.isoformat(),
            "outcome": call.outcome,
            "status": call.status,
            "model": call.model,
            "policy_mode": call.policy_mode,
            "risk_score": float(call.risk_score),
        }
        if call
        else None,
        "detectors": _detectors(call) if call else [],
        "findings": sorted((call.signals or {}).get("findings", {})) if call else [],
        "partially_checked": (call.signals or {}).get("partially_checked") if call else None,
        "rule": rule,
        # What the app sent with the call, from the record: its groundedness check
        # runs only on an answer, so a blocked call has documents and no check.
        "documents": {
            "count": int((call.signals or {})["context"].get("count") or 0),
            "ids": list((call.signals or {})["context"].get("ids") or []),
        }
        if call and isinstance((call.signals or {}).get("context"), dict)
        else None,
        "grounding": {
            "status": check.status,
            "score": float(check.score) if check.score is not None else None,
            "sentences_checked": check.sentences_checked,
            "unsupported_sentences": check.unsupported_sentences,
            "outcome": check.outcome,
        }
        if check
        else None,
        "proposal": await _proposal_evidence(session, item) if item.source == SUSPENSION else None,
        "customer_pattern": await customer_pattern(session, item, datetime.now(UTC)),
        "customer_suspension": await suspension_of(
            session, item.organization_id, item.application_id, item.customer_id
        ),
    }


async def customer(
    session: AsyncSession, organization_id: uuid.UUID, application_id: uuid.UUID, external: str
) -> EndUser | None:
    return (
        await session.execute(
            select(EndUser).where(
                EndUser.organization_id == organization_id,
                EndUser.application_id == application_id,
                EndUser.external_id == external,
            )
        )
    ).scalar_one_or_none()


async def describe_suspension(session: AsyncSession, row: EndUser) -> dict[str, Any] | None:
    """An active suspension: until when, why, and the policy or member that set it."""
    until = row.suspended_until
    if until is None or until <= datetime.now(UTC):
        return None
    policy = (
        await session.get(Policy, row.suspended_by_policy_id)
        if row.suspended_by_policy_id
        else None
    )
    member = (
        await session.get(Member, row.suspended_by_member_id)
        if row.suspended_by_member_id
        else None
    )
    return {
        "customer_id": str(row.id),
        "until": until.isoformat(),
        "reason": row.suspension_reason,
        "policy_id": str(policy.id) if policy else None,
        "policy": policy.display_name if policy else None,
        "member": member.username if member else None,
    }


async def suspension_of(
    session: AsyncSession,
    organization_id: uuid.UUID,
    application_id: uuid.UUID,
    external: str | None,
) -> dict[str, Any] | None:
    if not external:
        return None
    row = await customer(session, organization_id, application_id, external)
    return await describe_suspension(session, row) if row else None


def deciders(call: CallRecord) -> set[str]:
    """The policies whose acting revision decided the call."""
    found = {str(p) for p in (call.signals or {}).get("deciders") or []}
    if not found and call.policy_id and call.policy_mode == MODE_ENFORCE:
        found.add(str(call.policy_id))
    return found


async def lift_on_overturn(
    session: AsyncSession, call: CallRecord, *, member_id: uuid.UUID, item_id: uuid.UUID
) -> bool:
    """An overturned block takes back the suspension its policy set, if active."""
    if call.outcome != Outcome.BLOCKED or not call.customer_id:
        return False
    row = await customer(session, call.organization_id, call.application_id, call.customer_id)
    if (
        row is None
        or row.suspended_until is None
        or row.suspended_until <= datetime.now(UTC)
        or str(row.suspended_by_policy_id) not in deciders(call)
    ):
        return False
    before = customers.lift(row)
    await history.restart(row.id, str(before["by_policy"]), datetime.now(UTC))
    record(
        session,
        organization_id=call.organization_id,
        member_id=member_id,
        action="customer.unsuspended",
        target_type="customer",
        target_id=row.id,
        before=before,
        after={"lifted_by": "overturn", "review_item_id": str(item_id)},
    )
    return True


async def uncount(session: AsyncSession, call: CallRecord) -> None:
    """An overturned call stops counting toward its policies' history."""
    if not call.customer_id:
        return
    row = await customer(session, call.organization_id, call.application_id, call.customer_id)
    if row is not None and (policies := deciders(call)):
        await history.forget(row.id, policies, call.call_id)


# ---------------------------------------------------------------------------
# metrics
# ---------------------------------------------------------------------------


_COUNTS = """
    count(*) AS decided,
    count(*) FILTER (WHERE status = 'overturned') AS overturned,
    count(*) FILTER (
        WHERE status = 'overturned' AND outcome_at_call IN ('blocked','redacted')
    ) AS false_positives
"""
_DECIDED = """
    FROM governance.review_items
    WHERE organization_id = :org AND status <> 'open' AND decided_at >= :since AND NOT is_test
      AND source <> 'suspension'
      AND (CAST(:app AS uuid) IS NULL OR application_id = CAST(:app AS uuid))
      AND (CAST(:demo AS boolean) IS NULL OR demo = CAST(:demo AS boolean))
"""
_BY_DETECTOR = text(
    "SELECT key, "
    + _COUNTS
    + " FROM (SELECT unnest(detectors) AS key, status, outcome_at_call"
    + _DECIDED
    + ") d GROUP BY key ORDER BY key"
)
# Rule ids are unique only inside their policy.
_BY_RULE = text(
    "SELECT policy_id, key, " + _COUNTS + " FROM (SELECT policy_id, unnest(rules) AS key, "
    "status, outcome_at_call" + _DECIDED + ") d GROUP BY policy_id, key ORDER BY key"
)


def _rate(row: Any) -> dict[str, Any]:
    return {
        "decided": int(row.decided),
        "overturned": int(row.overturned),
        "false_positives": int(row.false_positives),
        "overturn_rate": round(row.overturned / row.decided, 4) if row.decided else 0.0,
    }


async def metrics(
    session: AsyncSession,
    organization_id: uuid.UUID,
    *,
    days: int,
    application_id: uuid.UUID | None,
    traffic: str = "all",
) -> dict[str, Any]:
    since = datetime.now(UTC) - timedelta(days=days)
    demo = {"all": None, "real": False, "demo": True}[traffic]
    call_scope = [
        CallRecord.organization_id == organization_id,
        CallRecord.is_test.is_(False),
        CallRecord.created_at >= since,
    ]
    dispute_scope = [
        Dispute.organization_id == organization_id,
        Dispute.created_at >= since,
        Dispute.is_test.is_(False),
    ]
    if application_id is not None:
        call_scope.append(CallRecord.application_id == application_id)
        dispute_scope.append(Dispute.application_id == application_id)
    if demo is not None:
        call_scope.append(
            (CallRecord.provider == DEMO.id) if demo else (CallRecord.provider != DEMO.id)
        )
        dispute_scope.append(Dispute.demo.is_(demo))
    calls = (
        await session.execute(select(func.count()).select_from(CallRecord).where(*call_scope))
    ).scalar_one()
    disputes = (
        await session.execute(select(func.count()).select_from(Dispute).where(*dispute_scope))
    ).scalar_one()

    params = {
        "org": organization_id,
        "since": since,
        "app": str(application_id) if application_id else None,
        "demo": demo,
    }
    by_detector = (await session.execute(_BY_DETECTOR, params)).all()
    by_rule = (await session.execute(_BY_RULE, params)).all()
    names: dict[uuid.UUID, str] = {
        policy_id: name
        for policy_id, name in (
            await session.execute(
                select(Policy.id, Policy.display_name).where(
                    Policy.organization_id == organization_id,
                    Policy.id.in_({row.policy_id for row in by_rule if row.policy_id}),
                )
            )
        ).all()
    }
    return {
        "days": days,
        "traffic": traffic,
        "calls": int(calls),
        "disputes": int(disputes),
        "disputes_per_1000_calls": round(disputes * 1000 / calls, 2) if calls else 0.0,
        "by_detector": [{"detector": row.key, **_rate(row)} for row in by_detector],
        "by_rule": [
            {
                "policy_id": str(row.policy_id) if row.policy_id else None,
                "policy": names.get(row.policy_id),
                "rule": row.key,
                **_rate(row),
            }
            for row in by_rule
        ],
    }
