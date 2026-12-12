"""Data requests (access, erasure, withdrawn consent), the sealed access report,
erasure, and the worker's training-sample writer."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography.exceptions import InvalidTag
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import jsonio
from app.core.logging import get_logger
from app.db.models import (
    CallRecord,
    DataKey,
    DataRequest,
    Dispute,
    EndUser,
    Erasure,
    ReviewItem,
    TrainingSample,
)
from app.db.redis import UNAVAILABLE, Purpose, client
from app.modules.customers import service as customers
from app.modules.privacy import keys
from app.modules.webhooks import service as webhooks

logger = get_logger(__name__)

REPORT_DAYS = 7

# The plain reason a customer reads for a call with no message of its own.
_REASONS = {
    "allowed": "Answered.",
    "redacted": "Answered, with personal data removed before it was sent.",
    "flagged": "Answered.",
    "blocked": "Not answered: it was stopped by the company's safety rules.",
    "refused": "Not answered: a usage limit applied.",
}
# Said beside a refusal a person reviewed and overturned, so the customer is not
# left reading the refusal as the last word.
OVERTURNED = "Reviewed: this should not have been refused."
# Customer-facing names for the kinds of data removed.
CATEGORIES = {
    "pii.aadhaar": "Aadhaar number",
    "pii.pan": "PAN number",
    "pii.card_number": "Card number",
    "pii.email": "Email address",
    "pii.phone": "Phone number",
    "pii.gstin": "GSTIN",
    "pii.ifsc": "IFSC code",
    "pii.iban": "Bank account number",
    "pii.ip_address": "IP address",
    "pii.passport_in": "Passport number",
    "pii.name": "Name",
    "pii.address": "Address",
    "pii.dob": "Date of birth",
}


# ---------------------------------------------------------------------------
# training samples (worker)
# ---------------------------------------------------------------------------


async def record_samples(session: AsyncSession, samples: list[dict[str, Any]]) -> int:
    """Write sealed samples, each only if its customer still has a data key, has
    not withdrawn, has no access or erasure request open, and their organisation
    still has training on. In a savepoint: a sample is never worth a ledger batch."""
    if not samples:
        return 0
    written = 0
    try:
        async with session.begin_nested():
            for sample in samples:
                result = await session.execute(
                    text("""
                        INSERT INTO privacy.training_samples
                            (id, organization_id, application_id, end_user_id, call_id,
                             created_at, ciphertext, labels)
                        SELECT :id, k.organization_id, k.application_id, k.end_user_id, :call,
                               :created, :ciphertext, CAST(:labels AS JSONB)
                        FROM privacy.data_keys k
                        JOIN identity.end_users u ON u.id = k.end_user_id
                        JOIN identity.organizations o ON o.id = k.organization_id
                        WHERE k.end_user_id = :end_user AND k.organization_id = :org
                          AND k.application_id = :app
                          AND u.consent_withdrawn_at IS NULL AND o.training_enabled
                          AND NOT EXISTS (
                              SELECT 1 FROM privacy.data_requests r
                              WHERE r.application_id = k.application_id
                                AND r.customer_id = u.external_id
                                AND r.type IN ('access', 'erasure')
                                AND r.status IN ('pending', 'ready'))
                        ON CONFLICT (id) DO NOTHING
                    """),
                    {
                        "id": uuid.UUID(str(sample["id"])),
                        "call": uuid.UUID(str(sample["call_id"])),
                        "created": datetime.fromisoformat(str(sample["created_at"])),
                        "ciphertext": str(sample["ciphertext"]),
                        "labels": jsonio.dumps(sample.get("labels") or {}).decode(),
                        "end_user": uuid.UUID(str(sample["end_user_id"])),
                        "org": uuid.UUID(str(sample["organization_id"])),
                        "app": uuid.UUID(str(sample["application_id"])),
                    },
                )
                written += keys.affected(result)
    except Exception:
        logger.exception("could not write training samples", extra={"count": len(samples)})
        return 0
    return written


# ---------------------------------------------------------------------------
# data requests
# ---------------------------------------------------------------------------


async def request_open(session: AsyncSession, application_id: uuid.UUID, customer: str) -> bool:
    """An access or erasure request waiting on a decision or a fetch: sampling
    stops from the moment one is opened, not when it completes."""
    found = await session.execute(
        select(DataRequest.id)
        .where(
            DataRequest.application_id == application_id,
            DataRequest.customer_id == customer,
            DataRequest.type.in_(("access", "erasure")),
            DataRequest.status.in_(("pending", "ready")),
        )
        .limit(1)
    )
    return found.first() is not None


async def counts(session: AsyncSession, end_user: EndUser) -> dict[str, int]:
    """What the officer decides on: how much there is, never what it says."""
    where_calls = (
        CallRecord.organization_id == end_user.organization_id,
        CallRecord.application_id == end_user.application_id,
        CallRecord.customer_id == end_user.external_id,
    )
    calls = (
        await session.execute(select(func.count()).select_from(CallRecord).where(*where_calls))
    ).scalar_one()
    samples = (
        await session.execute(
            select(func.count()).where(
                TrainingSample.organization_id == end_user.organization_id,
                TrainingSample.end_user_id == end_user.id,
            )
        )
    ).scalar_one()
    disputes = (
        await session.execute(
            select(func.count()).where(
                Dispute.organization_id == end_user.organization_id,
                Dispute.application_id == end_user.application_id,
                Dispute.customer_id == end_user.external_id,
            )
        )
    ).scalar_one()
    return {"calls": int(calls), "samples": int(samples), "disputes": int(disputes)}


async def open_request(
    session: AsyncSession,
    end_user: EndUser,
    kind: str,
    *,
    opened_by: str,
    member_id: uuid.UUID | None = None,
) -> DataRequest:
    request = DataRequest(
        id=uuid.uuid4(),
        organization_id=end_user.organization_id,
        application_id=end_user.application_id,
        end_user_id=end_user.id,
        customer_id=end_user.external_id,
        type=kind,
        status="pending",
        opened_by=opened_by,
        opened_by_member=member_id,
        counts=await counts(session, end_user),
        created_at=datetime.now(UTC),
    )
    session.add(request)
    if kind == "withdraw_consent":
        await withdraw(session, request, end_user)
    await session.flush()
    return request


async def withdraw(session: AsyncSession, request: DataRequest, end_user: EndUser) -> None:
    """Automatic: the customer is marked, their samples and data key go, done."""
    now = datetime.now(UTC)
    end_user.consent_withdrawn_at = end_user.consent_withdrawn_at or now
    end_user.consent_training = False
    removed = await keys.forget(session, end_user.organization_id, end_user.id)
    request.status = "completed"
    request.completed_at = now
    request.counts = {**request.counts, **removed}
    await completed(session, request)


async def completed(session: AsyncSession, request: DataRequest) -> None:
    """`data_request.completed` to the company's webhooks. An erasure names no
    customer: by then there is none to name, and the app knows its request id."""
    await webhooks.enqueue(
        session,
        organization_id=request.organization_id,
        application_id=request.application_id,
        kind="data_request.completed",
        data={
            "data_request_id": str(request.id),
            "type": request.type,
            "status": request.status,
            "customer_id": None if request.type == "erasure" else request.customer_id,
        },
    )


async def pending_of(session: AsyncSession, end_user: EndUser, kind: str) -> DataRequest | None:
    found: DataRequest | None = (
        await session.execute(
            select(DataRequest).where(
                DataRequest.organization_id == end_user.organization_id,
                DataRequest.application_id == end_user.application_id,
                DataRequest.end_user_id == end_user.id,
                DataRequest.type == kind,
                DataRequest.status.in_(("pending", "ready")),
            )
        )
    ).scalar_one_or_none()
    return found


# ---------------------------------------------------------------------------
# the access report
# ---------------------------------------------------------------------------


def _categories(call: CallRecord) -> list[str]:
    if not call.redactions:
        return []
    findings = (call.signals or {}).get("findings") or {}
    return sorted({CATEGORIES[k] for k in findings if k in CATEGORIES})


async def build_report(session: AsyncSession, end_user: EndUser) -> dict[str, Any]:
    """What Sentrara holds about one customer, for that customer: each call's
    time, outcome, plain reason (and whether a refusal was overturned), the
    categories of data removed and tokens, plus their stored training text.
    Never scores, detector or rule names, savings or anything about reviewers."""
    calls = (
        (
            await session.execute(
                select(CallRecord)
                .where(
                    CallRecord.organization_id == end_user.organization_id,
                    CallRecord.application_id == end_user.application_id,
                    CallRecord.customer_id == end_user.external_id,
                    CallRecord.is_test.is_(False),
                )
                .order_by(CallRecord.created_at)
            )
        )
        .scalars()
        .all()
    )
    _, messages = await customers.rule_messages(session, end_user.organization_id, calls)
    blocked = [call.call_id for call in calls if call.outcome == "blocked"]
    overturned = (
        set(
            (
                await session.execute(
                    select(ReviewItem.call_id).where(
                        ReviewItem.organization_id == end_user.organization_id,
                        ReviewItem.call_id.in_(blocked),
                        ReviewItem.status == "overturned",
                    )
                )
            ).scalars()
        )
        if blocked
        else set()
    )
    rows = [
        {
            "time": call.created_at.isoformat(),
            "outcome": "answered" if call.outcome in ("allowed", "flagged") else call.outcome,
            "reason": customers.shown_message(call, messages) or _REASONS[call.outcome],
            "reviewed": OVERTURNED if call.call_id in overturned else None,
            "removed": _categories(call),
            "tokens": call.tokens_in + call.tokens_out,
        }
        for call in calls
    ]
    stored: list[dict[str, Any]] = []
    data_key = await keys.stored_key(session, end_user.organization_id, end_user.id)
    if data_key is not None:
        samples = (
            (
                await session.execute(
                    select(TrainingSample)
                    .where(
                        TrainingSample.organization_id == end_user.organization_id,
                        TrainingSample.end_user_id == end_user.id,
                    )
                    .order_by(TrainingSample.created_at)
                )
            )
            .scalars()
            .all()
        )
        for sample in samples:
            try:
                opened = jsonio.loads(
                    keys.open_sealed(
                        data_key,
                        sample.ciphertext,
                        keys.sample_binding(
                            sample.organization_id, sample.end_user_id, sample.call_id
                        ),
                    )
                )
            except (InvalidTag, ValueError):
                continue
            stored.append(
                {
                    "time": sample.created_at.isoformat(),
                    "message": opened.get("prompt"),
                    "answer": opened.get("answer"),
                    # Where a made-up value stands in for one of theirs. Empty
                    # since text with personal data stopped being stored.
                    "replaced": [
                        {
                            "in": "answer" if span.get("side") == "answer" else "message",
                            "start": span.get("start"),
                            "end": span.get("end"),
                            "category": CATEGORIES.get(str(span.get("kind")), "Credential"),
                        }
                        for span in (sample.labels or {}).get("spans") or []
                    ],
                }
            )
    return {
        "customer_id": end_user.external_id,
        "generated_at": datetime.now(UTC).isoformat(),
        "calls": rows,
        "training_text": stored,
        "note": (
            "Your conversations themselves are kept by the company's own app. Messages "
            "in which any personal details were found are never stored for training."
        ),
    }


def _report_binding(request: DataRequest) -> str:
    return f"report:{request.organization_id}:{request.id}"


async def seal_report(session: AsyncSession, request: DataRequest, end_user: EndUser) -> None:
    """Under the customer's data key when they have one, so erasing it takes the
    report too; otherwise under a key derived for reports alone."""
    report = jsonio.dumps(await build_report(session, end_user))
    data_key = await keys.stored_key(session, end_user.organization_id, end_user.id)
    if data_key is not None:
        request.report_ciphertext = keys.seal(data_key, report, _report_binding(request))
        request.report_key = "data_key"
    else:
        request.report_ciphertext = keys.seal(keys.report_key(), report, _report_binding(request))
        request.report_key = "vault"
    del report
    request.report_expires_at = datetime.now(UTC) + timedelta(days=REPORT_DAYS)
    request.status = "ready"


async def open_report(session: AsyncSession, request: DataRequest) -> dict[str, Any] | None:
    """The report once, then it is deleted. None if it is gone or cannot open."""
    if (
        request.report_ciphertext is None
        or request.report_expires_at is None
        or request.report_expires_at <= datetime.now(UTC)
    ):
        return None
    if request.report_key == "data_key":
        key = (
            await keys.stored_key(session, request.organization_id, request.end_user_id)
            if request.end_user_id
            else None
        )
    else:
        key = keys.report_key()
    report: dict[str, Any] | None = None
    if key is not None:
        try:
            report = jsonio.loads(
                keys.open_sealed(key, request.report_ciphertext, _report_binding(request))
            )
        except (InvalidTag, ValueError):
            report = None
    request.report_ciphertext = None
    request.report_key = None
    request.delivered_at = datetime.now(UTC) if report is not None else None
    request.status = "completed" if report is not None else "expired"
    request.completed_at = datetime.now(UTC)
    await completed(session, request)
    return report


# ---------------------------------------------------------------------------
# erasure
# ---------------------------------------------------------------------------


def _scope(external_id: str) -> str:
    return hashlib.sha256(external_id.encode()).hexdigest()


async def _drop_redis(application_id: uuid.UUID, external_id: str, end_user_id: uuid.UUID) -> int:
    """Retry-key entries, held allowance, counted blocks and the customer's rate window."""
    patterns = (
        (Purpose.IDEMPOTENCY, f"idem:{application_id}:{_scope(external_id)[:32]}:*"),
        (Purpose.RATELIMIT, f"pending:{end_user_id}:*"),
        (Purpose.RATELIMIT, f"hist:{end_user_id}:*"),
        (Purpose.RATELIMIT, f"crl:{application_id}:{_scope(external_id)[:24]}:*"),
    )
    removed = 0
    for purpose, pattern in patterns:
        redis = client(purpose)
        try:
            found = [name async for name in redis.scan_iter(match=pattern, count=500)]
            if found:
                removed += int(await redis.delete(*found))
        except UNAVAILABLE:
            logger.warning(
                "could not clear a customer's Redis entries", extra={"kind": purpose.name}
            )
    return removed


async def erase(
    session: AsyncSession, request: DataRequest, end_user: EndUser, *, approved_by: uuid.UUID
) -> Erasure:
    """Erase one customer: their training text and data key go, their customer row
    goes, and everywhere their id appears it becomes one random token, so totals
    stay right and nothing links back. The id is outside the ledger's row hash,
    so the chain still verifies."""
    org, app, external = end_user.organization_id, end_user.application_id, end_user.external_id
    token = f"erased-{secrets.token_hex(12)}"
    # Session ids are tokenised with a salt that is then thrown away.
    salt = secrets.token_hex(16)
    found: dict[str, int] = dict(await keys.forget(session, org, end_user.id))

    calls = await session.execute(
        text("""
            UPDATE ledger.call_records
            SET customer_id = :token,
                session_id = CASE WHEN session_id IS NULL THEN NULL
                    ELSE 'erased-' || left(encode(sha256(convert_to(:salt || session_id, 'UTF8')), 'hex'), 24)
                END,
                idempotency_key = NULL
            WHERE organization_id = :org AND application_id = :app AND customer_id = :external
        """),
        {"token": token, "salt": salt, "org": org, "app": app, "external": external},
    )
    found["call_records"] = keys.affected(calls)
    for name, model in (("disputes", Dispute), ("review_items", ReviewItem)):
        result = await session.execute(
            update(model)
            .where(
                model.organization_id == org,
                model.application_id == app,
                model.customer_id == external,
            )
            .values(customer_id=token)
        )
        found[name] = keys.affected(result)
    requests = await session.execute(
        update(DataRequest)
        .where(
            DataRequest.organization_id == org,
            DataRequest.application_id == app,
            DataRequest.customer_id == external,
        )
        .values(customer_id=token)
    )
    found["data_requests"] = keys.affected(requests)
    # Audit events keep customer ids in `subjects`, outside the chain's hash; an
    # event the worker has not chained yet may still carry one in its values.
    replace_json = """replace({column}::text, to_jsonb(CAST(:external AS TEXT))::text,
                              to_jsonb(CAST(:token AS TEXT))::text)::jsonb"""
    holds = "strpos({column}::text, to_jsonb(CAST(:external AS TEXT))::text) > 0"
    bound = {"external": external, "token": token, "org": org}
    audit = await session.execute(
        text(
            "UPDATE audit.events SET subjects = "
            + replace_json.format(column="subjects")
            + " WHERE organization_id = :org AND "
            + holds.format(column="subjects")
        ),
        bound,
    )
    unchained = await session.execute(
        text(
            "UPDATE audit.events SET after = "
            + replace_json.format(column="after")
            + ", before = "
            + replace_json.format(column="before")
            + " WHERE organization_id = :org AND seq IS NULL AND ("
            + holds.format(column="after")
            + " OR "
            + holds.format(column="before")
            + ")"
        ),
        bound,
    )
    found["audit_events"] = keys.affected(audit) + keys.affected(unchained)
    # An exception list that named them: the policy, its revisions, the one enforcing.
    policies = 0
    for statement in (
        "UPDATE governance.policies SET definition = {d}, enforced_definition = "
        "CASE WHEN enforced_definition IS NULL THEN NULL ELSE {e} END "
        "WHERE organization_id = :org AND ({hd} OR coalesce({he}, false))",
        "UPDATE governance.policy_revisions SET definition = {d} "
        "WHERE organization_id = :org AND {hd}",
    ):
        result = await session.execute(
            text(
                statement.format(
                    d=replace_json.format(column="definition"),
                    e=replace_json.format(column="enforced_definition"),
                    hd=holds.format(column="definition"),
                    he=holds.format(column="enforced_definition"),
                )
            ),
            bound,
        )
        policies += keys.affected(result)
    found["policies"] = policies
    # Webhook events as stored for resending; deliveries and attempts hold no
    # customer id, only the event's.
    events = await session.execute(
        text(
            "UPDATE operations.webhook_events SET customer_id = CAST(:token AS TEXT), payload = "
            + replace_json.format(column="payload")
            + " WHERE organization_id = :org AND (customer_id = CAST(:external AS TEXT) OR "
            + holds.format(column="payload")
            + ")"
        ),
        bound,
    )
    found["webhook_events"] = keys.affected(events)
    # A file waiting to be downloaded could hold the id; it goes.
    files = await session.execute(
        text("""
            UPDATE operations.exports SET status = 'expired', archive = NULL, error = 'erasure'
            WHERE organization_id = :org AND status IN ('queued', 'ready')
        """),
        {"org": org},
    )
    found["exports_withdrawn"] = keys.affected(files)
    # Training bundles already exported with their samples: erasure cannot reach a
    # file outside Sentrara, so they are named, and `record-run` refuses them.
    bundles = (
        await session.execute(
            text("""
                UPDATE privacy.training_export_customers c SET erased_at = now()
                FROM privacy.training_exports e
                WHERE c.export_id = e.id AND c.end_user_id = :end_user
                RETURNING e.id, e.bundle_sha256, e.exported_at
            """),
            {"end_user": end_user.id},
        )
    ).all()
    found["redis_entries"] = await _drop_redis(app, external, end_user.id)
    gone = await session.execute(
        delete(EndUser).where(EndUser.id == end_user.id, EndUser.organization_id == org)
    )
    found["end_users"] = keys.affected(gone)

    now = datetime.now(UTC)
    request.status = "completed"
    request.completed_at = now
    request.customer_id = token
    await completed(session, request)
    erasure = Erasure(
        id=uuid.uuid4(),
        organization_id=org,
        application_id=app,
        data_request_id=request.id,
        erased_at=now,
        approved_by=approved_by,
        kinds=sorted(kind for kind, n in found.items() if n),
        counts=found,
        bundles=[
            {"export_id": str(i), "sha256": digest, "exported_at": at.isoformat()}
            for i, digest, at in bundles
        ],
    )
    session.add(erasure)
    await session.flush()
    return erasure


async def delete_all_training(session: AsyncSession, organization_id: uuid.UUID) -> dict[str, int]:
    """Every sample and data key in the organisation."""
    samples = await session.execute(
        delete(TrainingSample).where(TrainingSample.organization_id == organization_id)
    )
    data_keys = await session.execute(
        delete(DataKey).where(DataKey.organization_id == organization_id)
    )
    return {"training_samples": keys.affected(samples), "data_keys": keys.affected(data_keys)}
