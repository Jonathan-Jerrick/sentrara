"""What a policy is, and what it decides.

Pure functions over a validated definition. Nothing here touches the database,
the network, or the clock, which is what makes the same code usable in three
places that must agree: the live request path, the shadow evaluation written
onto every record, and the preview that replays a draft against traffic that has
already happened. If the preview used different logic from enforcement, it
would mislead people about what they were switching on.

The rule language stays small on purpose. Every extra operator gives a customer
another way to write a rule that behaves unexpectedly at the moment it starts
blocking production traffic.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, model_validator

from app.modules.detect.base import Span


class Phase(StrEnum):
    """When a rule can be judged.

    Nothing about the answer exists before the provider has produced it, so a
    rule that reads the response, or anything derived from it such as cost, has
    no value to compare at request time. Those rules are skipped rather than
    counted as non-matches, because "did not fire" and "could not be judged yet"
    are different facts. Conflating them lets a policy look clean in preview and
    then block on the first live call.
    """

    REQUEST = "request"
    RESPONSE = "response"
    # After the answer has gone: the groundedness check runs in the background.
    BACKGROUND = "background"


_PHASE_ORDER = {Phase.REQUEST: 0, Phase.RESPONSE: 1, Phase.BACKGROUND: 2}


class Outcome(StrEnum):
    ALLOWED = "allowed"
    FLAGGED = "flagged"
    REDACTED = "redacted"
    BLOCKED = "blocked"


# When several rules match, the strongest action wins. Redact and flag can both
# apply to one call; the outcome reports the stronger and the record keeps both.
_STRENGTH: dict[str, int] = {
    Outcome.ALLOWED: 0,
    Outcome.FLAGGED: 1,
    Outcome.REDACTED: 2,
    Outcome.BLOCKED: 3,
}

_ACTION_OUTCOME: dict[str, Outcome] = {
    "allow": Outcome.ALLOWED,
    "flag": Outcome.FLAGGED,
    "redact": Outcome.REDACTED,
    "block": Outcome.BLOCKED,
    # Blocks the call and suspends the customer; the strongest action.
    "suspend": Outcome.BLOCKED,
    # Lowers the answer's token ceiling; the call itself is untouched.
    "cap": Outcome.ALLOWED,
}

# Outcomes a customer's history is counted in.
HistoryOutcome = Literal["blocked", "flagged", "refused"]


def history_key(outcome: str, hours: int) -> str:
    """Where the gateway puts a customer's count for a history condition."""
    return f"history.{outcome}.{hours}"


def rank(outcome: str) -> int:
    return _STRENGTH.get(outcome, 0)


def strongest(*outcomes: str) -> str:
    return max(outcomes, key=rank, default=Outcome.ALLOWED)


# Findings a rule may only flag. Matched only by a rule that names them exactly,
# so an older `injection.*` block rule cannot start blocking on them, and a call
# flagged for nothing else never counts toward a suspension.
FLAG_ONLY = frozenset({"injection.possible"})


class SignalCondition(BaseModel):
    """Fires on something the scanner found in the text."""

    model_config = {"extra": "forbid"}

    type: Literal["signal"] = "signal"
    # An exact kind ("pii.email"), a family ("secret.*"), or everything ("*").
    signal: str = Field(min_length=1, max_length=64)
    where: Literal["prompt", "response", "any"] = "any"
    min_count: int = Field(default=1, ge=1, le=1000)

    def phase(self) -> Phase:
        return Phase.REQUEST if self.where == "prompt" else Phase.RESPONSE

    def sides(self) -> tuple[str, ...]:
        return ("prompt", "response") if self.where == "any" else (self.where,)

    def spans(self, scope: Scope | None, unless: Unless | None) -> dict[str, list[Span]]:
        """The located matches this condition covers, minus any the exception excuses."""
        if scope is None:
            return {}
        out: dict[str, list[Span]] = {}
        for side in self.sides():
            text = scope.texts.get(side, "")
            kept = [
                span
                for span in scope.spans.get(side, [])
                if _kind_matches(self.signal, span.kind)
                and not (unless and unless.excuses(text, span))
            ]
            if kept:
                out[side] = kept
        return out

    def count(
        self,
        findings: dict[str, dict[str, int]],
        scope: Scope | None = None,
        unless: Unless | None = None,
    ) -> int:
        """Matches by kind and side. Where the matches are located, an exception
        can excuse individual ones; elsewhere the detector's count stands."""
        located = self.spans(scope, unless)
        total = 0
        for kind, places in findings.items():
            if not _kind_matches(self.signal, kind):
                continue
            for side in self.sides():
                if scope is not None and any(s.kind == kind for s in scope.spans.get(side, [])):
                    total += sum(1 for s in located.get(side, []) if s.kind == kind)
                else:
                    total += places.get(side, 0)
        return total

    def matches(self, findings: dict[str, dict[str, int]]) -> bool:
        return self.count(findings) >= self.min_count


Metric = Literal[
    "risk_score",
    "cost_usd",
    "tokens_in",
    "tokens_out",
    "latency_ms",
    # Share of detectors that actually ran, 0 to 1. Lets a customer write
    # "refuse anything scored while a detector was down" rather than having to
    # trust a clean result that nothing looked at. Available in both phases,
    # unlike every other metric here, because it is known before the call.
    "coverage",
]


class MetricCondition(BaseModel):
    """Fires on a number the call produced."""

    model_config = {"extra": "forbid"}

    type: Literal["metric"] = "metric"
    metric: Metric
    op: Literal["gt", "gte", "lt", "lte"]
    # Scores and coverage are 0 to 1; cost, tokens and latency are far inside this,
    # wide enough that no stored definition fails to load.
    value: float = Field(ge=-1e9, le=1e9)

    def phase(self) -> Phase:
        # `coverage` is the exception: whether a detector was able to run is
        # known before the provider is called, so a rule on it can still
        # refuse — which is the only point at which refusing is honest.
        #
        # `risk_score` is deliberately not in that set even though the prompt
        # has been scored by then. Moving it would turn every existing
        # `risk_score > x` rule from a response-phase flag into a request-phase
        # block without anyone changing their policy, and a rule that starts
        # blocking traffic because we shipped is the worst kind of surprise.
        if self.metric == "coverage":
            return Phase.REQUEST
        return Phase.RESPONSE

    def matches(self, metrics: dict[str, float]) -> bool:
        actual = metrics.get(self.metric)
        if actual is None:
            return False
        return {
            "gt": actual > self.value,
            "gte": actual >= self.value,
            "lt": actual < self.value,
            "lte": actual <= self.value,
        }[self.op]


class GroundednessCondition(BaseModel):
    """Fires when the answer scored below `below` against the documents the
    request supplied. Judged after the answer has gone, so it can only flag."""

    model_config = {"extra": "forbid"}

    type: Literal["groundedness"] = "groundedness"
    below: float = Field(gt=0, le=1)

    def phase(self) -> Phase:
        return Phase.BACKGROUND

    def matches(self, metrics: dict[str, float]) -> bool:
        actual = metrics.get("groundedness")
        return actual is not None and actual < self.below


class PartiallyCheckedCondition(BaseModel):
    """Fires when a check did not finish on this call: out of time, no free
    thread, or only part of the text read. Optionally one detector only, and
    with `turn: newest`, only when the injection check did not read the
    customer's newest turn whole."""

    model_config = {"extra": "forbid"}

    type: Literal["partially_checked"] = "partially_checked"
    detector: str | None = Field(default=None, max_length=32, pattern=r"^[a-z_]{1,32}$")
    where: Literal["prompt", "response", "any"] = "any"
    turn: Literal["newest"] | None = None

    @model_validator(mode="after")
    def _newest_is_the_injection_checks(self) -> PartiallyCheckedCondition:
        if self.turn == "newest" and (self.detector != "injection" or self.where != "prompt"):
            raise ValueError(
                "`turn: newest` applies to the injection check on the prompt: "
                'set `detector: "injection"` and `where: "prompt"`'
            )
        return self

    def phase(self) -> Phase:
        return Phase.REQUEST if self.where == "prompt" else Phase.RESPONSE

    def matches(self, findings: dict[str, dict[str, int]]) -> bool:
        sides = ("prompt", "response") if self.where == "any" else (self.where,)
        wanted = f"partially_checked.{self.detector}" if self.detector else "partially_checked."
        if self.turn:
            wanted = f"{wanted}.{self.turn}"
        return any(
            places.get(side, 0) > 0
            for kind, places in findings.items()
            if (kind == wanted if self.detector else kind.startswith(wanted))
            for side in sides
        )


class HistoryCondition(BaseModel):
    """Fires on what this customer's calls came to: "3 blocks in 24 hours",
    counted since their last lift for this policy. The call being judged counts
    when this policy's other rules give it that outcome, so the third block is
    the one that suspends. An anonymous call has no history and never matches."""

    model_config = {"extra": "forbid"}

    type: Literal["history"] = "history"
    outcome: HistoryOutcome = "blocked"
    at_least: int = Field(ge=1, le=1000)
    within_hours: int = Field(ge=1, le=720)

    def phase(self) -> Phase:
        return Phase.REQUEST

    def matches(self, metrics: dict[str, float], plus: int = 0) -> bool:
        return metrics.get(history_key(self.outcome, self.within_hours), 0) + plus >= self.at_least


class AlwaysCondition(BaseModel):
    """Every call, for a rule that should simply apply, such as an answer cap."""

    model_config = {"extra": "forbid"}

    type: Literal["always"] = "always"

    def phase(self) -> Phase:
        return Phase.REQUEST

    def matches(self, metrics: dict[str, float]) -> bool:
        return True


Condition = Annotated[
    SignalCondition
    | MetricCondition
    | GroundednessCondition
    | PartiallyCheckedCondition
    | HistoryCondition
    | AlwaysCondition,
    Field(discriminator="type"),
]


class Unless(BaseModel):
    """When a rule should leave a match alone."""

    model_config = {"extra": "forbid"}

    # Skip a match with one of these words within `within_chars` of it, on
    # either side: "loan account 1234 5678 9012" is not an Aadhaar number.
    near_words: list[Annotated[str, Field(min_length=1, max_length=60)]] = Field(
        default_factory=list, max_length=20
    )
    within_chars: int = Field(default=20, ge=1, le=200)
    # Skip the rule entirely for these models or these customer ids.
    models: list[Annotated[str, Field(min_length=1, max_length=128)]] = Field(
        default_factory=list, max_length=50
    )
    customers: list[Annotated[str, Field(min_length=1, max_length=200)]] = Field(
        default_factory=list, max_length=200
    )

    def excuses(self, text: str, span: Span) -> bool:
        if not self.near_words or not text:
            return False
        around = text[max(0, span.start - self.within_chars) : span.end + self.within_chars]
        around = around.lower()
        return any(word.lower() in around for word in self.near_words)

    def skips(self, scope: Scope | None) -> bool:
        if scope is None:
            return False
        if scope.customer is not None and scope.customer in self.customers:
            return True
        return any(model in self.models for model in scope.models)


class Rule(BaseModel):
    model_config = {"extra": "forbid"}

    id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    description: str = Field(default="", max_length=300)
    # `redact` replaces each located match with a typed placeholder; on a kind
    # that has no location, such as a classifier score, it can only flag.
    action: Literal["allow", "flag", "redact", "block", "suspend", "cap"] = "flag"
    when: Condition
    unless: Unless | None = None
    # For `suspend`: how long the customer is suspended.
    hours: int | None = Field(default=None, ge=1, le=720)
    # For `suspend`: reaching the count proposes the suspension for a person to
    # confirm. False suspends at once, which the company has to choose.
    confirm: bool = True
    # For `cap`: the most tokens the answer may use.
    max_tokens: int | None = Field(default=None, ge=1, le=100_000)
    # What the customer is told. The only text from a rule that ever leaves
    # Sentrara; rule and policy names stay inside.
    customer_message: str = Field(default="", max_length=300)

    @model_validator(mode="after")
    def _actions_fit_their_conditions(self) -> Rule:
        if isinstance(self.when, GroundednessCondition) and self.action not in ("flag", "allow"):
            raise ValueError(
                "a groundedness rule can only flag: it is judged after the answer has gone"
            )
        if (
            isinstance(self.when, SignalCondition)
            and self.when.signal in FLAG_ONLY
            and self.action not in ("flag", "allow")
        ):
            raise ValueError(f"`{self.when.signal}` can only be flagged, never acted on")
        if self.action == "suspend" and self.hours is None:
            raise ValueError("a suspend rule needs `hours`")
        if self.action != "suspend" and not self.confirm:
            raise ValueError("`confirm` applies only to a suspend rule")
        if (
            self.action == "suspend"
            and isinstance(self.when, HistoryCondition)
            and self.when.outcome == "refused"
        ):
            # A suspension starts on the call that reaches the count, and a
            # refused call is never judged.
            raise ValueError("a suspend rule can count blocked or flagged calls, not refused ones")
        if self.action == "cap":
            if self.max_tokens is None:
                raise ValueError("a cap rule needs `max_tokens`")
            # The ceiling is set on the request; a condition judged on the
            # answer would arrive after the answer was written.
            if self.when.phase() != Phase.REQUEST:
                raise ValueError("a cap rule needs a condition known before the call is sent")
        return self


class PolicyDefinition(BaseModel):
    """A rule set. Rules are independent; there is no ordering and no fallthrough.

    Deliberately not a first-match-wins list: rule order is the single most
    common source of "why didn't my policy fire", and every rule being evaluated
    means the record shows everything that matched rather than only the first.
    """

    model_config = {"extra": "forbid"}

    rules: list[Rule] = Field(default_factory=list, max_length=50)


@dataclass(slots=True)
class Scope:
    """What the live path knows beyond counts: the text, where each match sits,
    the model and the customer. Preview replays stored counts and has none of it."""

    texts: dict[str, str] = field(default_factory=dict)
    spans: dict[str, list[Span]] = field(default_factory=dict)
    # The requested model as sent and as forwarded, either of which an exception may name.
    models: tuple[str, ...] = ()
    customer: str | None = None


@dataclass(slots=True)
class Decision:
    outcome: str = Outcome.ALLOWED
    matched: list[str] = field(default_factory=list)
    # Rules that could not be judged in this phase. Carried so a caller can tell
    # a clean evaluation from an incomplete one.
    deferred: list[str] = field(default_factory=list)
    actions: set[str] = field(default_factory=set)
    # Located matches to replace, by side.
    redact: dict[str, list[Span]] = field(default_factory=dict)
    # The customer message of the first matching rule for each outcome.
    messages: dict[str, str] = field(default_factory=dict)
    # The longest suspension and the lowest answer cap any matching rule asks for.
    suspend_hours: int | None = None
    # The suspend rule behind `suspend_hours`, whose `confirm` decides whether
    # the customer is suspended or a suspension is proposed.
    suspend_rule: Rule | None = None
    cap_tokens: int | None = None
    # The condition type of each matched rule.
    kinds: set[str] = field(default_factory=set)
    # Matched rules that name a flag-only finding.
    advisory: set[str] = field(default_factory=set)
    # The strongest outcome of the matched rules that may count toward a history
    # condition: every rule but flag-only findings and checks that did not finish.
    counted: str = Outcome.ALLOWED

    @property
    def counts(self) -> bool:
        """The outcome came from a rule that may count, whatever else matched."""
        return self.outcome != Outcome.ALLOWED and self.counted == self.outcome

    @property
    def partial_only(self) -> bool:
        """Acted on only because a check did not finish: a capacity fact, not a
        question an analyst can answer, so it never goes to the review queue."""
        return (
            self.outcome != Outcome.ALLOWED
            and not self.counts
            and not self.advisory
            and "partially_checked" in self.kinds
        )

    @property
    def advisory_only(self) -> bool:
        """Flagged only for a flag-only finding: for the review queue, never a
        call that counts toward a suspension."""
        return self.outcome != Outcome.ALLOWED and not self.counts and bool(self.advisory)

    def as_json(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "outcome": self.outcome,
            "matched": self.matched,
            "deferred": self.deferred,
            "actions": sorted(self.actions),
        }
        if self.partial_only:
            body["partial_only"] = True
        if self.advisory_only:
            body["advisory_only"] = True
        return body


def evaluate(
    definition: PolicyDefinition,
    *,
    findings: dict[str, dict[str, int]],
    metrics: dict[str, float],
    phase: Phase = Phase.RESPONSE,
    scope: Scope | None = None,
) -> Decision:
    decision = Decision()
    counted: list[Rule] = []
    for rule in definition.rules:
        judged_in = rule.when.phase()
        if _PHASE_ORDER[judged_in] > _PHASE_ORDER[phase]:
            decision.deferred.append(rule.id)
            continue
        if phase == Phase.BACKGROUND and judged_in != Phase.BACKGROUND:
            # Already judged inline; judging it again would count it twice.
            continue
        if rule.unless is not None and rule.unless.skips(scope):
            continue
        if isinstance(rule.when, HistoryCondition):
            # After the other rules, which decide whether this call counts.
            counted.append(rule)
            continue

        if isinstance(rule.when, SignalCondition):
            hit = rule.when.count(findings, scope, rule.unless) >= rule.when.min_count
        elif isinstance(rule.when, PartiallyCheckedCondition):
            hit = rule.when.matches(findings)
        else:
            hit = rule.when.matches(metrics)
        if hit:
            _apply(decision, rule, scope)

    # Read once, before any history rule: whether this call counts must not
    # depend on which history rule happened to be listed first. A flag-only
    # finding or a check that could not finish never counts toward a suspension.
    own = decision.counted
    for rule in counted:
        when = rule.when
        if not isinstance(when, HistoryCondition):
            continue
        this = 1 if own == when.outcome else 0
        if rule.action == "suspend" and not this:
            # Only a call this policy itself blocks (or flags) can start a
            # suspension; an innocent message after the count never does.
            continue
        if when.matches(metrics, plus=this):
            _apply(decision, rule, scope)
    return decision


def _apply(decision: Decision, rule: Rule, scope: Scope | None) -> None:
    decision.matched.append(rule.id)
    decision.kinds.add(rule.when.type)
    if isinstance(rule.when, SignalCondition) and rule.when.signal in FLAG_ONLY:
        decision.advisory.add(rule.id)
    outcome = _ACTION_OUTCOME[rule.action]
    if outcome == Outcome.REDACTED:
        located = (
            rule.when.spans(scope, rule.unless) if isinstance(rule.when, SignalCondition) else {}
        )
        if located:
            for side, spans in located.items():
                decision.redact.setdefault(side, []).extend(spans)
        else:
            # Nothing located to replace: a score, or a replay without text.
            outcome = Outcome.FLAGGED
    decision.actions.add(rule.action if outcome != Outcome.FLAGGED else "flag")
    if rule.action == "suspend" and rule.hours and rule.hours > (decision.suspend_hours or 0):
        decision.suspend_hours = rule.hours
        decision.suspend_rule = rule
    if rule.action == "cap" and rule.max_tokens:
        decision.cap_tokens = min(decision.cap_tokens or rule.max_tokens, rule.max_tokens)
    # A proposed suspension has not happened, so its message must not be shown.
    if rule.customer_message and not (rule.action == "suspend" and rule.confirm):
        decision.messages.setdefault(outcome, rule.customer_message)
    decision.outcome = strongest(decision.outcome, outcome)
    if rule.id not in decision.advisory and rule.when.type != "partially_checked":
        decision.counted = strongest(decision.counted, outcome)


def _kind_matches(pattern: str, kind: str) -> bool:
    if kind in FLAG_ONLY:
        return pattern == kind
    if pattern == "*":
        return True
    if pattern.endswith(".*"):
        return kind.startswith(pattern[:-1])
    return kind == pattern
