"""Try a policy on sample text with the gateway's own detectors and evaluator.
The text lives only for this request: nothing is written, logged, counted or
billed. It takes a detector thread only when one is free."""

from __future__ import annotations

import time
import uuid
from typing import Annotated, Literal

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select

from app.core.config import get_settings
from app.core.errors import Busy, NotFound, RateLimited
from app.core.logging import get_logger
from app.db.models import Application, Policy, PolicyRevision
from app.db.redis import UNAVAILABLE, Purpose, client
from app.deps import SessionDep
from app.modules.detect import pipeline as detect
from app.modules.detect import redact
from app.modules.detect.base import Side
from app.modules.gateway.pipeline import located, response_skips, scan_context
from app.modules.governance import engine
from app.modules.governance.rules import Outcome, Phase, Scope
from app.modules.identity.deps import Actor, require
from app.modules.identity.permissions import Permission

logger = get_logger(__name__)

router = APIRouter(prefix="/api/v1/sandbox", tags=["policies"])

# Live traffic comes first: a person pasting in a loop must not crowd it out.
PER_MINUTE = 20

BLOCKED_REQUEST = "This request can't be answered."
BLOCKED_ANSWER = "This answer can't be shown."


class SandboxIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    application_id: uuid.UUID
    text: str = Field(min_length=1, max_length=8000)
    side: Literal["prompt", "response"] = "prompt"
    # A policy and one of its revisions, in any state; none means every
    # policy active on the application, each as it runs today.
    policy_id: uuid.UUID | None = None
    version: int | None = Field(default=None, ge=1, le=2_147_483_647)


class DetectorOut(BaseModel):
    detector: str
    tier: int
    score: float
    signals: dict[str, float]
    ms: float
    degraded: bool
    reason: str | None
    # "not needed": no loaded rule reads what it finds, so it did not run.
    skipped: str | None


class RunOut(BaseModel):
    policy: str
    version: int
    mode: str
    outcome: str
    matched: list[str]


class SandboxOut(BaseModel):
    side: str
    detectors: list[DetectorOut]
    findings: dict[str, int]
    partially_checked: list[str]
    verdicts: list[RunOut]
    # What enforcing revisions do, and what would happen if those in shadow
    # enforced too.
    outcome: str
    shadow_outcome: str
    # What the provider would receive (a request) or the customer would see
    # (an answer); null when the text would be stopped.
    forwarded_text: str | None
    customer_message: str | None
    redactions: int
    # History conditions read the customer's past calls; sample text has none.
    history_ignored: bool


async def _throttle(actor: Actor) -> None:
    window = int(time.time() // 60)
    key = f"sandbox:{actor.member.id}:{window}"
    try:
        redis = client(Purpose.RATELIMIT)
        used = await redis.incr(key)
        if used == 1:
            await redis.expire(key, 90)
    except UNAVAILABLE:
        logger.warning("sandbox rate limiter unavailable, request allowed through")
        return
    if used > PER_MINUTE:
        raise RateLimited(
            "That's a lot of tries in one minute. Wait a moment and run it again.",
            retry_after_s=60 - (time.time() % 60),
        )


async def _policies(
    session: SessionDep, actor: Actor, application: Application, body: SandboxIn
) -> list[Policy]:
    if body.policy_id is None:
        return await engine.load(session, application)

    policy = (
        await session.execute(
            select(Policy).where(
                Policy.id == body.policy_id,
                Policy.organization_id == actor.organization_id,
                or_(
                    Policy.application_id.is_(None),
                    Policy.application_id == body.application_id,
                ),
            )
        )
    ).scalar_one_or_none()
    if policy is None:
        raise NotFound("No such policy for this application.", param="policy_id")
    revision = (
        await session.execute(
            select(PolicyRevision).where(
                PolicyRevision.policy_id == policy.id,
                PolicyRevision.version == (body.version or policy.version),
            )
        )
    ).scalar_one_or_none()
    if revision is None:
        raise NotFound("No such revision.", param="version")
    # Judged as if it were the approved revision, whatever its state. Never
    # added to the session, so it cannot be flushed.
    return [
        Policy(
            id=policy.id,
            organization_id=policy.organization_id,
            name=policy.name,
            display_name=policy.display_name,
            mode=engine.MODE_ENFORCE,
            definition=revision.definition,
            version=revision.version,
            enforced_version=revision.version,
            enforced_definition=revision.definition,
        )
    ]


def _has_history(policies: list[Policy]) -> bool:
    return any(
        (rule.get("when") or {}).get("type") == "history"
        for policy in policies
        for run in engine.runs(policy)
        for rule in run.definition.get("rules") or []
    )


@router.post("", response_model=SandboxOut, summary="Try policies on sample text")
async def sandbox(
    body: SandboxIn,
    actor: Annotated[Actor, require(Permission.POLICIES_WRITE)],
    session: SessionDep,
) -> SandboxOut:
    application = (
        await session.execute(
            select(Application).where(
                Application.id == body.application_id,
                Application.organization_id == actor.organization_id,
            )
        )
    ).scalar_one_or_none()
    if application is None:
        raise NotFound("No such application.", param="application_id")
    await _throttle(actor)
    policies = await _policies(session, actor, application, body)

    side = Side.PROMPT if body.side == "prompt" else Side.RESPONSE
    assessment = await detect.assess(
        body.text,
        side,
        context=scan_context(application),
        skip=response_skips(policies) if side is Side.RESPONSE else frozenset(),
        # Nobody's answer waits on this, so it gets the longest budget.
        budget=get_settings().tier1_budget_cap_ms,
        wait=False,
    )
    if any(r.degraded and r.reason == detect.BUSY for r in assessment.results):
        raise Busy()
    spans = located(body.text, assessment)
    verdict = engine.judge(
        policies,
        findings=assessment.tally(),
        metrics={"risk_score": assessment.risk, "coverage": assessment.coverage},
        phase=Phase.REQUEST if side is Side.PROMPT else Phase.RESPONSE,
        scope=Scope(texts={side.value: body.text}, spans={side.value: spans}),
    )

    forwarded: str | None = body.text
    redactions = 0
    message = verdict.message
    if verdict.blocked:
        forwarded = None
        message = message or (BLOCKED_REQUEST if side is Side.PROMPT else BLOCKED_ANSWER)
    elif chosen := verdict.redact.get(side.value):
        forwarded, redactions = redact.apply(body.text, chosen)

    return SandboxOut(
        side=side.value,
        detectors=[
            DetectorOut(
                detector=r.detector,
                tier=r.tier,
                score=round(r.peak, 4),
                signals={s.kind: round(s.score, 4) for s in r.signals},
                ms=round(r.latency_ms, 1),
                degraded=r.degraded,
                reason=r.reason,
                skipped=r.skipped,
            )
            for r in assessment.results
        ],
        findings={kind: sum(n.values()) for kind, n in assessment.tally().items()},
        partially_checked=assessment.partial,
        verdicts=[
            RunOut(
                policy=key,
                version=int(detail.get("version") or 0),
                mode=str(detail.get("mode")),
                outcome=str(detail.get("outcome") or Outcome.ALLOWED),
                matched=list(detail.get("matched") or []),
            )
            for key, detail in verdict.detail.items()
        ],
        outcome=verdict.outcome,
        shadow_outcome=verdict.shadow or Outcome.ALLOWED,
        forwarded_text=forwarded,
        customer_message=message,
        redactions=redactions,
        history_ignored=_has_history(policies),
    )
