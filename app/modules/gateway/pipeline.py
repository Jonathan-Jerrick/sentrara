"""The governed loop, with no HTTP in it: scan, judge, price and record. Text is used
in memory and leaves only as a SHA-256."""

from __future__ import annotations

import asyncio
import hashlib
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.crypto import Sealed, unseal
from app.core.errors import SpendCapReached
from app.core.logging import get_logger
from app.db.models import Application, CallRecord, Policy, ProviderConnection
from app.modules.customers import history
from app.modules.customers import service as customers
from app.modules.detect import patterns, redact
from app.modules.detect import pipeline as detect
from app.modules.detect.base import ScanContext, Side, Span
from app.modules.detect.models import Injection
from app.modules.gateway import optimise, upstream
from app.modules.gateway.guard import WindowVerdict
from app.modules.governance import engine as governance
from app.modules.governance.rules import Outcome, Phase, Scope, strongest
from app.modules.ledger.emit import emit
from app.modules.review import held
from app.modules.scoring import describe
from app.providers.pricing import cost_usd
from app.providers.registry import Provider

logger = get_logger(__name__)


# Past this many characters, pattern work leaves the event loop for a thread.
LARGE_TEXT = 32_768


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# ---------------------------------------------------------------------------
# the conversation as one text, and back
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Segment:
    """Where one piece of message text sits inside the flattened conversation."""

    message: int
    part: int | None
    start: int
    end: int


@dataclass(slots=True)
class Flattened:
    text: str
    segments: list[Segment]


def flattened(messages: list[dict[str, Any]]) -> Flattened:
    """Every message, not only the latest: a credential pasted three turns ago
    is still forwarded upstream on this call."""
    chunks: list[str] = []
    segments: list[Segment] = []
    cursor = 0

    def add(text: str, message: int, part: int | None) -> None:
        nonlocal cursor
        if not text:
            return
        if chunks:
            chunks.append("\n")
            cursor += 1
        chunks.append(text)
        segments.append(Segment(message, part, cursor, cursor + len(text)))
        cursor += len(text)

    for index, message in enumerate(messages):
        content = message.get("content")
        if isinstance(content, str):
            add(content, index, None)
        elif isinstance(content, list):
            for part_index, part in enumerate(content):
                if isinstance(part, dict) and isinstance(part.get("text"), str):
                    add(part["text"], index, part_index)
    return Flattened("".join(chunks), segments)


def newest_customer_message(
    messages: list[dict[str, Any]], flat: Flattened
) -> tuple[int, int] | None:
    """Where the last user message sits in the flattened text, if there is one."""
    for index in range(len(messages) - 1, -1, -1):
        if isinstance(messages[index], dict) and messages[index].get("role") == "user":
            own = [segment for segment in flat.segments if segment.message == index]
            return (own[0].start, own[-1].end) if own else None
    return None


def earlier_turns(flat: Flattened, focus: tuple[int, int] | None) -> tuple[tuple[int, int], ...]:
    """Where each message before the newest customer message sits, oldest first."""
    if focus is None:
        return ()
    spans: dict[int, tuple[int, int]] = {}
    for segment in flat.segments:
        if segment.end > focus[0]:
            break
        start, _ = spans.get(segment.message, (segment.start, segment.end))
        spans[segment.message] = (start, segment.end)
    return tuple(spans.values())


def scan_context(
    application: Application,
    focus: tuple[int, int] | None = None,
    documents: tuple[str, ...] = (),
    turns: tuple[tuple[int, int], ...] = (),
    cache: bool = False,
) -> ScanContext:
    """`cache` keys scores of checked segments under the application; off
    wherever nothing may be written, such as the sandbox."""
    return ScanContext(
        focus=focus,
        documents=documents,
        turns=turns,
        topics=tuple(application.topic_scope or ()),
        topic_examples=tuple(application.topic_examples or ()),
        never_redact=tuple(application.never_redact_words or ()),
        cache_scope=str(application.id) if cache else None,
    )


def located(text: str, assessment: detect.Assessment) -> list[Span]:
    """Pattern matches plus the recogniser's spans, which never overlap them."""
    return sorted([*patterns.find_spans(text), *assessment.spans], key=lambda span: span.start)


def redact_messages(messages: list[dict[str, Any]], flat: Flattened, spans: list[Span]) -> int:
    """Replace spans found in the flattened text inside the messages themselves.

    A span that crosses from one message into the next is clipped to each, so
    nothing of it is forwarded.
    """
    total = 0
    for segment in flat.segments:
        local = [
            Span(
                s.kind,
                max(s.start, segment.start) - segment.start,
                min(s.end, segment.end) - segment.start,
            )
            for s in spans
            if s.start < segment.end and s.end > segment.start
        ]
        if not local:
            continue
        message = messages[segment.message]
        if segment.part is None:
            message["content"], count = redact.apply(message["content"], local)
        else:
            part = message["content"][segment.part]
            part["text"], count = redact.apply(part["text"], local)
        total += count
    return total


def redacted_types(spans: list[Span]) -> tuple[str, ...]:
    """Category names, never values or positions: "pii.pan" is "pan", any secret "secret"."""
    return tuple(
        sorted({"secret" if s.kind.startswith("secret.") else s.kind.split(".")[-1] for s in spans})
    )


def _tally(spans: list[Span], side: str) -> dict[str, dict[str, int]]:
    return {kind: {side: n} for kind, n in Counter(s.kind for s in spans).items()}


# ---------------------------------------------------------------------------
# the provider key
# ---------------------------------------------------------------------------


async def provider_connection(
    session: AsyncSession, application: Application
) -> ProviderConnection | None:
    """The application's one connection, not decrypted, so a refused call never
    materialises the key. No platform-key fallback."""
    return (
        await session.execute(
            select(ProviderConnection).where(
                ProviderConnection.application_id == application.id,
                ProviderConnection.organization_id == application.organization_id,
            )
        )
    ).scalar_one_or_none()


def unseal_key(connection: ProviderConnection) -> str:
    """Decrypted for this one call, as late as possible."""
    return unseal(
        Sealed(ciphertext=connection.ciphertext, nonce=connection.nonce),
        get_settings().credential_key,
    )


async def assert_within_budget(session: AsyncSession, application: Application) -> None:
    """Refuse once this month's spend has reached the application's budget.

    Zero means no ceiling, a deliberate setting, checked for explicitly.
    """
    cap = application.monthly_budget_usd
    if cap is None or cap <= 0:
        return
    spent = Decimal(
        str(
            (
                await session.execute(
                    select(func.coalesce(func.sum(CallRecord.cost_usd), 0)).where(
                        CallRecord.organization_id == application.organization_id,
                        CallRecord.application_id == application.id,
                        CallRecord.is_test.is_(False),
                        CallRecord.created_at >= func.date_trunc("month", func.now()),
                    )
                )
            ).scalar_one()
        )
    )
    if spent >= cap:
        raise SpendCapReached(f"{spent:.4f}", f"{cap:.2f}")


# ---------------------------------------------------------------------------
# the request phase
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Inspection:
    """What the request phase concluded, before the provider is involved."""

    assessment: detect.Assessment
    policies: list[Policy]
    verdict: governance.Verdict
    flat: Flattened
    spans: list[Span]
    # The calls each history condition counted, for a proposed suspension.
    counted: history.History = field(default_factory=history.History)

    @property
    def blocked(self) -> bool:
        return self.verdict.blocked


async def inspect(
    session: AsyncSession,
    application: Application,
    flat: Flattened,
    *,
    models: tuple[str, ...],
    customer: str | None,
    focus: tuple[int, int] | None = None,
    is_test: bool = False,
    documents: tuple[str, ...] = (),
    since: dict[str, str] | None = None,
    end_user_id: uuid.UUID | None = None,
) -> Inspection:
    """Scan the prompt and judge it before anything is forwarded: the only point at
    which blocking is honest."""
    policies = await governance.load(session, application)
    context = scan_context(application, focus, documents, earlier_turns(flat, focus), cache=True)
    newest = (focus[1] - focus[0]) if focus else len(flat.text)
    if newest > Injection.newest_chars() and governance.refuses_unchecked_newest(policies):
        # Refused whatever its first words say, so no model reads it.
        assessment = await detect.oversized(flat.text, Side.PROMPT, context)
    else:
        assessment = await detect.assess(flat.text, Side.PROMPT, context=context)
    if len(flat.text) > LARGE_TEXT:
        # The patterns again over a long text: off the event loop, like tier 0.
        spans = await asyncio.to_thread(located, flat.text, assessment)
    else:
        spans = located(flat.text, assessment)
    counted = await history.count(
        session,
        application,
        policies,
        customer=customer,
        end_user_id=end_user_id,
        is_test=is_test,
        since=since,
    )
    verdict = governance.judge(
        policies,
        findings=assessment.tally(),
        metrics={"risk_score": assessment.risk, "coverage": assessment.coverage},
        history=counted.counts,
        phase=Phase.REQUEST,
        scope=Scope(
            texts={"prompt": flat.text},
            spans={"prompt": spans},
            models=models,
            customer=customer,
        ),
    )
    return Inspection(assessment, policies, verdict, flat, spans, counted)


SUSPENDED_BY_POLICY = "suspended_by_policy"


# ---------------------------------------------------------------------------
# the response phase
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Context:
    """Everything recording needs that the capture does not carry."""

    call_id: uuid.UUID
    application: Application
    api_key_id: uuid.UUID | None
    is_test: bool
    provider: Provider
    model: str
    prompt_text: str
    started: float
    inspection: Inspection
    # The model as requested and as forwarded, which a policy exception may name.
    models: tuple[str, ...] = ()
    # The company's own customer and conversation ids, as its app sent them.
    end_user: str | None = None
    end_user_id: uuid.UUID | None = None
    consent_training: bool = False
    end_session: str | None = None
    idempotency_key: str | None = None
    stripped: list[str] = field(default_factory=list)
    request_redactions: int = 0
    # The kinds removed from the request, as category names only ("pan",
    # "aadhaar", "secret"), so the company's app can tell its customer.
    redacted_types: tuple[str, ...] = ()
    # Count, ids and hash of the grounding documents, for the record.
    context_meta: dict[str, Any] | None = None
    # The documents themselves, held only in memory for the background
    # groundedness check; never recorded.
    grounding: list[dict[str, str]] = field(default_factory=list)
    # The messages as forwarded, after redaction and the optimisations.
    forwarded: list[dict[str, Any]] = field(default_factory=list)
    trimmed_chars: int = 0
    deduped_chars: int = 0
    capped: bool = False
    reasoning_set: bool = False
    # Set on an answer served from the cache: the original call's tokens and cost.
    cache_saved: tuple[int, Decimal] | None = None
    # Where the newest customer message sits in `prompt_text`.
    focus: tuple[int, int] | None = None
    # Whether this call may give a training sample: training on, consent sent
    # and not withdrawn, a live key.
    training: bool = False
    # The customer's tokens set aside for this call; the record settles it.
    reservation: customers.Reservation | None = None


@dataclass(slots=True)
class Review:
    """The answer judged: what to act on, and what to record."""

    assessment: detect.Assessment
    # From the answer's own findings and the call's metrics; enforced on it.
    acting: governance.Verdict
    # Over both sides, for the shadow outcome and the policy credit.
    overall: governance.Verdict
    spans: list[Span]
    risk: float
    findings: dict[str, dict[str, int]]


def _metrics(
    context: Context, capture: upstream.Capture, risk: float, coverage: float
) -> dict[str, float]:
    cost = cost_usd(context.provider.id, context.model, capture.tokens_in, capture.tokens_out)
    return {
        "risk_score": risk,
        "cost_usd": float(cost) if cost is not None else 0.0,
        "tokens_in": float(capture.tokens_in),
        "tokens_out": float(capture.tokens_out),
        "latency_ms": (time.perf_counter() - context.started) * 1000,
        "coverage": coverage,
    }


def response_skips(policies: list[Policy]) -> frozenset[str]:
    """Detectors not run on the answer: the recogniser, unless a rule reads it."""
    return frozenset() if governance.reads_recognised_answer(policies) else frozenset({"entities"})


async def review(context: Context, capture: upstream.Capture) -> Review:
    prompt_side = context.inspection.assessment
    response_side = (
        await detect.assess(
            capture.text,
            Side.RESPONSE,
            context=scan_context(context.application),
            skip=response_skips(context.inspection.policies),
        )
        if capture.text
        else detect.Assessment(side=Side.RESPONSE)
    )
    spans = located(capture.text, response_side)
    findings = detect.merge(prompt_side, response_side)
    # Billed for output that contains no text: reasoning models do this when
    # the whole budget goes to the reasoning channel.
    if capture.tokens_out > 0 and not capture.text.strip():
        findings.setdefault("quality.empty_response", {})["response"] = 1
    risk = max(prompt_side.risk, response_side.risk)
    if "quality.empty_response" in findings:
        risk = max(risk, detect.WEIGHTS["quality"])
    coverage = min(prompt_side.coverage, response_side.coverage)
    metrics = _metrics(context, capture, risk, coverage)
    customer = context.end_user

    acting = governance.judge(
        context.inspection.policies,
        findings=response_side.tally(),
        metrics=metrics,
        phase=Phase.RESPONSE,
        scope=Scope(
            texts={"response": capture.text},
            spans={"response": spans},
            models=context.models,
            customer=customer,
        ),
    )
    overall = governance.judge(
        context.inspection.policies,
        findings=findings,
        metrics=metrics,
        phase=Phase.RESPONSE,
        scope=Scope(
            texts={"prompt": context.prompt_text, "response": capture.text},
            spans={"prompt": context.inspection.spans, "response": spans},
            models=context.models,
            customer=customer,
        ),
    )
    return Review(response_side, acting, overall, spans, risk, findings)


def window_judge(context: Context) -> Any:
    """Judge one held-back window of a streamed answer, tier 0 only."""
    policies = context.inspection.policies

    def judge(text: str) -> WindowVerdict:
        spans = patterns.find_spans(text)
        verdict = governance.judge(
            policies,
            findings=_tally(spans, "response"),
            metrics={},
            phase=Phase.RESPONSE,
            scope=Scope(
                texts={"response": text},
                spans={"response": spans},
                models=context.models,
                customer=context.end_user,
            ),
        )
        return WindowVerdict(
            block=verdict.blocked,
            message=verdict.message,
            redact=verdict.redact.get("response", []),
        )

    return judge


def apply_to_body(body: dict[str, Any], result: Review) -> tuple[str, int]:
    """Act on a non-streamed answer before the customer sees it.

    Returns the outcome acted on and how many spans were replaced.
    """
    choices = body.get("choices") or []
    message = (choices[0].get("message") or {}) if choices else {}
    if result.acting.blocked:
        if choices:
            message["content"] = result.acting.message or "This answer can't be shown."
            message.pop("tool_calls", None)
            choices[0]["finish_reason"] = "content_filter"
        return Outcome.BLOCKED, 0
    spans = result.acting.redact.get("response", [])
    if spans and isinstance(message.get("content"), str):
        message["content"], count = redact.apply(message["content"], spans)
        return Outcome.REDACTED, count
    return result.acting.outcome if result.acting.outcome == Outcome.FLAGGED else Outcome.ALLOWED, 0


def refusal_saving(prompt_text: str) -> dict[str, Any]:
    """A call refused before the provider. The worker adds the application's
    average answer and prices it; the whole figure is an estimate."""
    return {
        "mechanism": "refusal",
        "basis": "estimated",
        "prompt_tokens": optimise.estimate_tokens(len(prompt_text)),
    }


def _savings(context: Context, capture: upstream.Capture) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def priced(tokens_in: int, tokens_out: int = 0) -> str:
        cost = cost_usd(context.provider.id, context.model, tokens_in, tokens_out)
        return str(cost) if cost is not None else "0"

    if context.cache_saved is not None:
        # The whole call was saved; trimming a prompt nobody was sent saved nothing more.
        tokens, cost = context.cache_saved
        return [
            {"mechanism": "cache", "basis": "measured", "tokens": tokens, "cost_usd": str(cost)}
        ]
    forwarded_chars = optimise.message_chars(context.forwarded)
    for mechanism, chars in (
        ("history_trim", context.trimmed_chars),
        ("duplicate_documents", context.deduped_chars),
    ):
        if chars <= 0:
            continue
        if capture.tokens_in > 0 and forwarded_chars > 0:
            # Priced at this call's own tokens per character, apportioned.
            tokens, basis = round(chars * capture.tokens_in / forwarded_chars), "measured"
        else:
            tokens, basis = optimise.estimate_tokens(chars), "estimated"
        events.append(
            {"mechanism": mechanism, "basis": basis, "tokens": tokens, "cost_usd": priced(tokens)}
        )
    for mechanism, applied in (
        ("answer_ceiling", context.capped),
        ("reasoning_effort", context.reasoning_set),
    ):
        if applied:
            events.append(
                {"mechanism": mechanism, "basis": "applied", "tokens": 0, "cost_usd": "0"}
            )
    return events


async def record_refusal(
    *,
    call_id: uuid.UUID,
    application: Application,
    api_key_id: uuid.UUID | None,
    is_test: bool,
    provider: Provider,
    model: str,
    prompt_text: str,
    started: float,
    reason: str,
    customer: str | None,
    end_user_id: uuid.UUID | None,
    consent: bool,
    session_id: str | None,
    signals: dict[str, Any] | None = None,
) -> None:
    """A call refused before any scan, recorded like any call with no tokens or cost;
    the reason code is `error_code`."""
    signals = {"refusal": reason, **(signals or {})}
    if customer is None:
        signals["anonymous"] = True
    try:
        queued = await emit(
            {
                "call_id": str(call_id),
                "organization_id": str(application.organization_id),
                "application_id": str(application.id),
                "api_key_id": str(api_key_id) if api_key_id else None,
                "is_test": is_test,
                "end_user_id": str(end_user_id) if end_user_id else None,
                "created_at": datetime.now(UTC).isoformat(),
                "route": "chat.completions",
                "provider": provider.id,
                "model": model,
                "status": "refused",
                "tokens_in": 0,
                "tokens_out": 0,
                "cost_usd": "0",
                "latency_ms": round((time.perf_counter() - started) * 1000, 2),
                "overhead_ms": round((time.perf_counter() - started) * 1000, 2),
                "prompt_sha256": sha(prompt_text),
                "response_sha256": "",
                "risk_score": 0,
                "outcome": "refused",
                "signals": signals,
                "consent_training": consent,
                "customer_id": customer,
                "session_id": session_id,
                "error_code": reason,
                "savings": [refusal_saving(prompt_text)],
            }
        )
        if queued and customer is not None:
            await held.remember(
                {"call_id": str(call_id), "application_id": str(application.id),
                 "customer_id": customer}
            )  # fmt: skip
    except Exception:
        logger.exception("failed to record a refusal", extra={"call_id": str(call_id)})


@dataclass(slots=True)
class Recorded:
    """What happened, in the shape a surface needs to render it."""

    call_id: uuid.UUID
    status: str
    outcome: str
    risk: float
    redactions: int
    flags: list[describe.Flag]
    cost_usd: Decimal | None
    tokens_in: int
    tokens_out: int
    latency_ms: float
    shadow_outcome: str | None
    coverage: float = 1.0
    degraded: list[str] = field(default_factory=list)
    # Whether the record reached the stream. An answer whose record did not
    # is not handed over.
    queued: bool = False
    # The answer as judged, for a training sample.
    review: Review | None = None


def _signals(
    context: Context,
    result: Review,
    *,
    risk: float,
    scored: str,
    coverage: float,
    outcome: str,
    blocked: bool,
    suspension: dict[str, Any] | None,
    proposed: dict[str, Any] | None,
) -> tuple[dict[str, Any], list[str]]:
    """The record's signals, and the detectors that could not run."""
    request_verdict, verdict = context.inspection.verdict, result.overall
    prompt_side, response_side = context.inspection.assessment, result.assessment
    signals: dict[str, Any] = {
        "risk": round(risk, 4),
        # The detectors' view alone, before any policy: "high" is what makes an
        # otherwise untouched call `flagged`. Named so it is never mistaken for
        # the call's outcome.
        "risk_band": "high" if scored == Outcome.FLAGGED else "low",
        "findings": result.findings,
        "coverage": round(coverage, 3),
        "actions": sorted(request_verdict.actions | result.acting.actions),
    }
    unavailable = sorted(set(prompt_side.unavailable) | set(response_side.unavailable))
    if unavailable:
        # So "nothing was found" can be told apart from "nothing looked".
        signals["degraded"] = unavailable
    # Checks that did not finish on this call's own text: out of time, no free
    # thread, or only part of the text read. Listed by side.
    partial = {
        side.side.value: side.partial for side in (prompt_side, response_side) if side.partial
    }
    if partial:
        signals["partially_checked"] = partial
    detail = {**request_verdict.detail, **verdict.detail}
    if detail:
        signals["policies"] = detail
    if context.context_meta:
        signals["context"] = context.context_meta
    if context.end_user is None:
        signals["anonymous"] = True
    decider = context.inspection.verdict if blocked else verdict
    if decider.policy_id and decider.policy_mode == governance.MODE_ENFORCE:
        # Which revision and rules decided the call, for the review queue. Only
        # an enforcing policy decides; a shadow one is in `policies`.
        signals["decided_by"] = {"version": decider.policy_version, "rules": decider.matched}
    elif outcome == Outcome.FLAGGED and scored == Outcome.FLAGGED:
        # No enforcing rule: the detectors' score alone crossed the flag line.
        signals["flagged_by"] = "risk_score"
    if decider.deciders:
        signals["deciders"] = decider.deciders
    if decider.advisory_only:
        # Flagged only for a flag-only finding: never counted toward a suspension.
        signals["advisory_only"] = True
    if decider.capacity_only:
        # Refused or flagged only because a check could not finish: a capacity
        # fact, never counted toward a suspension.
        signals["capacity_only"] = True
    if suspension is not None:
        # The call that set a suspension, so a timeline shows it as that.
        signals["suspension"] = suspension
    if proposed is not None:
        # The block that proposed a suspension, or added to an open proposal.
        signals["suspension_proposed"] = proposed

    return signals, unavailable


async def record(
    context: Context,
    capture: upstream.Capture,
    *,
    blocked: bool = False,
    reviewed: Review | None = None,
    acted: str = Outcome.ALLOWED,
    response_redactions: int = 0,
    suspension: dict[str, Any] | None = None,
    proposed: dict[str, Any] | None = None,
) -> Recorded:
    """Score, judge, price and queue the record. Never raises. `acted` is what was done
    to the answer; `reviewed` the judgement it acted on."""
    application = context.application
    total_ms = (time.perf_counter() - context.started) * 1000
    request_verdict = context.inspection.verdict

    if blocked:
        result = Review(
            detect.Assessment(side=Side.RESPONSE),
            governance.Verdict(),
            request_verdict,
            [],
            context.inspection.assessment.risk,
            context.inspection.assessment.tally(),
        )
    else:
        result = reviewed or await review(context, capture)

    prompt_side = context.inspection.assessment
    response_side = result.assessment
    risk = result.risk
    coverage = min(prompt_side.coverage, response_side.coverage)
    cost = cost_usd(context.provider.id, context.model, capture.tokens_in, capture.tokens_out)
    verdict = result.overall

    # Scoring alone never escalates past `flagged`; acting belongs to a policy
    # the company switched on after watching it in shadow.
    scored = Outcome.FLAGGED if risk >= 0.35 else Outcome.ALLOWED
    # A response rule that wanted to act but could not (the stream had already
    # gone, or the detector that fired only runs at the end) is recorded as a flag.
    wanted = result.acting.outcome
    unacted = (
        Outcome.FLAGGED
        if wanted != Outcome.ALLOWED and acted == Outcome.ALLOWED
        else Outcome.ALLOWED
    )
    # An enforcing rule judged over both sides ("where: any", such as the
    # starters' partially-checked rule) matched: too late to act on either
    # side, so a flag, as a rule that cannot act is recorded everywhere else.
    across = Outcome.FLAGGED if verdict.outcome != Outcome.ALLOWED else Outcome.ALLOWED
    redactions = context.request_redactions + response_redactions
    request_acted = Outcome.REDACTED if context.request_redactions else request_verdict.outcome
    outcome = strongest(
        scored,
        Outcome.BLOCKED if blocked else request_acted,
        acted,
        unacted,
        across,
    )

    signals, unavailable = _signals(
        context,
        result,
        risk=risk,
        scored=scored,
        coverage=coverage,
        outcome=outcome,
        blocked=blocked,
        suspension=suspension,
        proposed=proposed,
    )

    evidence = {**prompt_side.detectors_json(), **response_side.detectors_json()}

    if blocked:
        status = "blocked"
    elif capture.status_code < 400:
        status = "ok"
    else:
        status = "error"

    shadow = strongest(request_verdict.shadow or Outcome.ALLOWED, verdict.shadow or Outcome.ALLOWED)
    has_policies = bool(context.inspection.policies)

    result_out = Recorded(
        call_id=context.call_id,
        status=status,
        outcome=outcome,
        risk=risk,
        redactions=redactions,
        flags=describe.flags(result.findings),
        cost_usd=cost,
        tokens_in=capture.tokens_in,
        tokens_out=capture.tokens_out,
        latency_ms=total_ms,
        shadow_outcome=shadow if has_policies else None,
        coverage=coverage,
        degraded=unavailable,
        review=None if blocked else result,
    )

    leader = request_verdict if blocked else verdict
    if blocked:
        savings = [refusal_saving(context.prompt_text)]
        by_reason: dict[str, int] = {}
    else:
        # A call the provider failed saved nothing: there was no answer to be cheaper.
        savings = _savings(context, capture) if status == "ok" else []
        by_reason = optimise.usage_by_reason(
            context.forwarded,
            [d["text"] for d in context.grounding],
            tokens_in=capture.tokens_in,
            tokens_out=capture.tokens_out,
            tokens_reasoning=capture.tokens_reasoning,
        )
    try:
        payload: dict[str, Any] = {
            "call_id": str(context.call_id),
            "organization_id": str(application.organization_id),
            "application_id": str(application.id),
            "api_key_id": str(context.api_key_id) if context.api_key_id else None,
            "is_test": context.is_test,
            "end_user_id": str(context.end_user_id) if context.end_user_id else None,
            "created_at": datetime.now(UTC).isoformat(),
            "route": "chat.completions",
            "provider": context.provider.id,
            "model": context.model,
            "status": status,
            "tokens_in": capture.tokens_in,
            "tokens_out": capture.tokens_out,
            "tokens_reasoning": capture.tokens_reasoning,
            # None, not 0, when the model is not in the price table.
            "cost_usd": str(cost) if cost is not None else None,
            "latency_ms": round(total_ms, 2),
            "ttft_ms": round(capture.ttft_ms, 2) if capture.ttft_ms is not None else None,
            "overhead_ms": round(max(0.0, total_ms - capture.upstream_ms), 2),
            "prompt_sha256": sha(context.prompt_text),
            "response_sha256": sha(capture.text) if capture.text else "",
            "risk_score": risk,
            "outcome": outcome,
            "signals": signals,
            "redactions": redactions,
            "consent_training": context.consent_training,
            "policy_id": leader.policy_id,
            "policy_mode": leader.policy_mode,
            "policy_version": leader.policy_version,
            "shadow_outcome": shadow if has_policies else None,
            "customer_id": context.end_user,
            "session_id": context.end_session,
            "idempotency_key": context.idempotency_key,
            "error_code": SUSPENDED_BY_POLICY
            if suspension is not None
            else None
            if capture.status_code < 400
            else str(capture.status_code),
            "cache_hit": context.cache_saved is not None,
            "finish_reason": (capture.finish_reason or None) if not blocked else None,
            "detectors": evidence,
            "usage_by_reason": by_reason,
            # For the worker, which writes them beside the record.
            "savings": savings,
        }
        if await emit(payload):
            result_out.queued = True
            await customers.hold(payload, context.reservation)
            # Counted now, not when the worker writes it, so a history
            # condition holds while the worker is down.
            await history.note(payload, context.inspection.policies)
            # So the customer can dispute it before the worker has written it.
            await held.remember(payload)
    except Exception:
        # Logged, and reported as not queued, so the caller can refuse the call.
        logger.exception("failed to build call record", extra={"call_id": str(context.call_id)})

    return result_out
