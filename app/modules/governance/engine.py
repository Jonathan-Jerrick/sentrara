"""Running an application's policies against a call.

Every policy in scope is evaluated the same way whatever its mode; the mode
decides only whether the verdict is acted on or written down. Its approved
revision acts, and a newer unapproved one runs beside it in shadow.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.db.models import Application, Policy
from app.modules.detect.base import Span
from app.modules.governance.rules import (
    Outcome,
    Phase,
    PolicyDefinition,
    Rule,
    Scope,
    evaluate,
    rank,
    strongest,
)

logger = get_logger(__name__)

MODE_OFF = "off"
MODE_DRAFT = "draft"
MODE_SHADOW = "shadow"
MODE_AWAITING = "awaiting_approval"
MODE_ENFORCE = "enforce"
# States whose latest revision is evaluated, in shadow.
_WATCHED = (MODE_SHADOW, MODE_AWAITING)


@dataclass(frozen=True, slots=True)
class Run:
    """One definition of one policy to evaluate, and whether it may act."""

    key: str
    definition: dict[str, Any]
    version: int
    acting: bool


def runs(policy: Policy) -> list[Run]:
    """What a policy contributes to a call."""
    if policy.mode == MODE_OFF:
        return []
    out: list[Run] = []
    if policy.enforced_definition is not None and policy.enforced_version is not None:
        out.append(Run(policy.name, policy.enforced_definition, policy.enforced_version, True))
    if policy.mode in _WATCHED and policy.version != policy.enforced_version:
        # The candidate is keyed apart so the record shows both verdicts.
        key = f"{policy.name}@v{policy.version}" if out else policy.name
        out.append(Run(key, policy.definition, policy.version, False))
    return out


@dataclass(slots=True)
class Verdict:
    """What the policies decided, and what the gateway is allowed to do about it."""

    # What the gateway acts on: only enforcing policies contribute.
    outcome: str = Outcome.ALLOWED
    # What would have happened if every evaluated policy were enforcing. This
    # is the column a customer reads before deciding to switch a policy on.
    shadow: str | None = None
    policy_id: str | None = None
    policy_name: str | None = None
    policy_mode: str | None = None
    policy_version: int | None = None
    # The rules behind the leading verdict.
    matched: list[str] = field(default_factory=list)
    # Every policy whose acting revision produced the outcome acted on; a
    # history condition counts only its own policy's calls.
    deciders: list[str] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)
    # From enforcing policies only: what to replace, by side, and what to tell
    # the customer about the outcome acted on.
    redact: dict[str, list[Span]] = field(default_factory=dict)
    message: str | None = None
    actions: set[str] = field(default_factory=set)
    # From enforcing policies: suspend the customer for this long, cap the answer.
    suspend_hours: int | None = None
    # The policy whose suspend rule set `suspend_hours`: (id, display name), the
    # revision acting, and the rule itself.
    suspended_by: tuple[str, str] | None = None
    suspend_version: int | None = None
    suspend_rule: Rule | None = None
    cap_tokens: int | None = None
    # Every enforcing policy that acted only flagged a flag-only finding.
    advisory_only: bool = False
    # Every enforcing policy behind the outcome matched only because a check did
    # not finish: a capacity refusal or flag, never counted toward a suspension.
    capacity_only: bool = False

    @property
    def blocked(self) -> bool:
        return self.outcome == Outcome.BLOCKED


# What the entity recogniser finds; every other personal-data kind is a pattern.
_RECOGNISED = frozenset({"pii.name", "pii.address", "pii.dob", "pii.*", "*"})


def reads_recognised_answer(policies: list[Policy]) -> bool:
    """Whether any live or shadowing revision has a rule on names, addresses or
    dates of birth that can read the answer. If none does, the recogniser,
    the slowest detector on an answer, is not run there."""
    for policy in policies:
        for run in runs(policy):
            for rule in run.definition.get("rules") or []:
                when = rule.get("when") or {}
                if (
                    when.get("type") == "signal"
                    and when.get("where", "any") != "prompt"
                    and str(when.get("signal") or "") in _RECOGNISED
                ):
                    return True
    return False


def refuses_unchecked_newest(policies: list[Policy]) -> bool:
    """Whether an enforcing revision blocks a newest turn the injection check
    could not read whole, as "Stop prompt injection" does."""
    for policy in policies:
        for run in runs(policy):
            if not run.acting:
                continue
            for rule in run.definition.get("rules") or []:
                when = rule.get("when") or {}
                if (
                    rule.get("action") in ("block", "suspend")
                    and when.get("type") == "partially_checked"
                    and when.get("turn") == "newest"
                    and not rule.get("unless")
                ):
                    return True
    return False


async def load(session: AsyncSession, application: Application) -> list[Policy]:
    """The organisation-wide policies plus this application's own, minus any off.
    Drafts are loaded: one may still have an approved revision enforcing."""
    rows = (
        (
            await session.execute(
                select(Policy)
                .where(
                    Policy.organization_id == application.organization_id,
                    or_(Policy.application_id.is_(None), Policy.application_id == application.id),
                    Policy.mode != MODE_OFF,
                )
                # A stable order, so the same call credits the same policy.
                .order_by(Policy.name, Policy.id)
            )
        )
        .scalars()
        .all()
    )
    return list(rows)


def judge(
    policies: list[Policy],
    *,
    findings: dict[str, dict[str, int]],
    metrics: dict[str, float],
    phase: Phase,
    scope: Scope | None = None,
    history: dict[str, dict[str, float]] | None = None,
) -> Verdict:
    """`history` is each policy's own counts for its history conditions, by policy id."""
    verdict = Verdict()
    if not policies:
        return verdict

    verdict.shadow = Outcome.ALLOWED
    per_policy: dict[str, Any] = {}
    leader: tuple[int, int] = (0, 0)
    messages: dict[str, str] = {}
    acted: list[tuple[str, str]] = []
    advisory: list[bool] = []
    capacity: list[tuple[str, bool]] = []

    for policy in policies:
        for run in runs(policy):
            try:
                definition = PolicyDefinition.model_validate(run.definition)
            except Exception:
                # A definition can stop validating when the schema moves under
                # it. That must not take the call down, so it is skipped.
                logger.exception("policy definition is not valid", extra={"policy": str(policy.id)})
                continue

            own = (history or {}).get(str(policy.id))
            decision = evaluate(
                definition,
                findings=findings,
                metrics={**metrics, **own} if own else metrics,
                phase=phase,
                scope=scope,
            )
            mode = MODE_ENFORCE if run.acting else MODE_SHADOW
            per_policy[run.key] = {"mode": mode, "version": run.version, **decision.as_json()}

            verdict.shadow = strongest(verdict.shadow, decision.outcome)
            if run.acting:
                if decision.outcome != Outcome.ALLOWED:
                    advisory.append(decision.advisory_only)
                    capacity.append((decision.outcome, decision.partial_only))
                if not decision.advisory_only:
                    acted.append((str(policy.id), decision.outcome))
                verdict.outcome = strongest(verdict.outcome, decision.outcome)
                verdict.actions |= decision.actions
                for side, spans in decision.redact.items():
                    verdict.redact.setdefault(side, []).extend(spans)
                for outcome, message in decision.messages.items():
                    messages.setdefault(outcome, message)
                if decision.suspend_hours and decision.suspend_hours > (verdict.suspend_hours or 0):
                    verdict.suspend_hours = decision.suspend_hours
                    verdict.suspended_by = (str(policy.id), policy.display_name or policy.name)
                    verdict.suspend_version = run.version
                    verdict.suspend_rule = decision.suspend_rule
                if decision.cap_tokens:
                    verdict.cap_tokens = min(
                        verdict.cap_tokens or decision.cap_tokens, decision.cap_tokens
                    )

            # The record credits the policy a person will go and read: one
            # that acted before one that only watched, then the strongest.
            strength = (int(run.acting), rank(decision.outcome))
            if decision.outcome != Outcome.ALLOWED and strength > leader:
                leader = strength
                verdict.policy_id = str(policy.id)
                verdict.policy_name = policy.display_name or policy.name
                verdict.policy_mode = mode
                verdict.policy_version = run.version
                verdict.matched = decision.matched

    verdict.message = messages.get(verdict.outcome)
    verdict.detail = per_policy
    if verdict.outcome != Outcome.ALLOWED:
        verdict.deciders = sorted({pid for pid, outcome in acted if outcome == verdict.outcome})
        verdict.advisory_only = bool(advisory) and all(advisory)
        behind = [partial for outcome, partial in capacity if outcome == verdict.outcome]
        verdict.capacity_only = bool(behind) and all(behind)
    return verdict
