"""Policy evaluation (`governance.rules.evaluate`) over any valid definition.

Definitions are built from the Pydantic models with a hand-written strategy per
condition, since `st.from_type` cannot see the cross-field validators (a cap
needs a request-phase condition, a suspend needs hours, a flag-only signal can
only be flagged). A drawn rule the validators refuse becomes a plain flag rule
on the same condition, which is always valid.
"""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from app.modules.detect.base import Span
from app.modules.governance.rules import (
    FLAG_ONLY,
    AlwaysCondition,
    Decision,
    GroundednessCondition,
    HistoryCondition,
    MetricCondition,
    Outcome,
    PartiallyCheckedCondition,
    Phase,
    PolicyDefinition,
    Rule,
    Scope,
    SignalCondition,
    Unless,
    evaluate,
    history_key,
    rank,
    strongest,
)

KINDS = (
    "pii.email",
    "pii.aadhaar",
    "secret.aws_access_key",
    "injection.possible",
    "injection.score",
    "toxicity.hate",
    "partially_checked.injection",
    "partially_checked.injection.newest",
    "partially_checked.pii",
)
PATTERNS = (*KINDS, "pii.*", "secret.*", "injection.*", "partially_checked.*", "*")
SIDES = ("prompt", "response")
WHERE = ("prompt", "response", "any")
MODELS = ("gpt-4o", "llama-3")
CUSTOMERS = ("cust-1", "cust-2")
HOURS = (1, 24)
WORDS = ("loan", "account", "test")
# Outcome per action as the rules module documents it.
ACTION_OUTCOME = {
    "allow": Outcome.ALLOWED,
    "flag": Outcome.FLAGGED,
    "redact": Outcome.REDACTED,
    "block": Outcome.BLOCKED,
    "suspend": Outcome.BLOCKED,
    "cap": Outcome.ALLOWED,
}

conditions = st.one_of(
    st.builds(
        SignalCondition,
        signal=st.sampled_from(PATTERNS),
        where=st.sampled_from(WHERE),
        min_count=st.integers(1, 3),
    ),
    st.builds(
        MetricCondition,
        metric=st.sampled_from(
            ("risk_score", "cost_usd", "tokens_in", "tokens_out", "latency_ms", "coverage")
        ),
        op=st.sampled_from(("gt", "gte", "lt", "lte")),
        value=st.sampled_from((-1.0, 0.0, 0.5, 1.0, 100.0)),
    ),
    st.builds(GroundednessCondition, below=st.sampled_from((0.3, 0.7, 1.0))),
    st.builds(
        PartiallyCheckedCondition,
        detector=st.sampled_from((None, "injection", "pii")),
        where=st.sampled_from(WHERE),
    ),
    st.just(PartiallyCheckedCondition(detector="injection", where="prompt", turn="newest")),
    st.builds(
        HistoryCondition,
        outcome=st.sampled_from(("blocked", "flagged", "refused")),
        at_least=st.integers(1, 4),
        within_hours=st.sampled_from(HOURS),
    ),
    st.just(AlwaysCondition()),
)
unlesses = st.none() | st.builds(
    Unless,
    near_words=st.lists(st.sampled_from(WORDS), max_size=2),
    within_chars=st.integers(1, 30),
    models=st.lists(st.sampled_from(MODELS), max_size=1),
    customers=st.lists(st.sampled_from(CUSTOMERS), max_size=1),
)
ACTIONS = ("allow", "flag", "redact", "block", "suspend", "cap")


@st.composite
def rules(draw: st.DrawFn, rule_id: str, actions: tuple[str, ...] = ACTIONS) -> Rule:
    when = draw(conditions)
    fields: dict[str, Any] = {
        "id": rule_id,
        "action": draw(st.sampled_from(actions)),
        "when": when,
        "unless": draw(unlesses),
        "customer_message": draw(st.sampled_from(("", "Not allowed."))),
    }
    if fields["action"] == "suspend":
        fields["hours"] = draw(st.integers(1, 720))
        fields["confirm"] = draw(st.booleans())
    if fields["action"] == "cap":
        fields["max_tokens"] = draw(st.integers(1, 1000))
    try:
        return Rule(**fields)
    except ValidationError:
        return Rule(id=rule_id, action="flag", when=when, unless=fields["unless"])


@st.composite
def definitions(draw: st.DrawFn, max_rules: int = 8) -> list[Rule]:
    count = draw(st.integers(0, max_rules))
    return [draw(rules(f"r{i}")) for i in range(count)]


findings_maps = st.dictionaries(
    st.sampled_from(KINDS), st.dictionaries(st.sampled_from(SIDES), st.integers(0, 4)), max_size=5
)
metrics_maps = st.fixed_dictionaries(
    {},
    optional={
        "risk_score": st.floats(0, 1),
        "cost_usd": st.floats(0, 10),
        "tokens_in": st.integers(0, 2000).map(float),
        "tokens_out": st.integers(0, 2000).map(float),
        "latency_ms": st.floats(0, 5000),
        "coverage": st.floats(0, 1),
        "groundedness": st.floats(0, 1),
        **{
            history_key(outcome, hours): st.integers(0, 5).map(float)
            for outcome in ("blocked", "flagged", "refused")
            for hours in HOURS
        },
    },
)


@st.composite
def scopes(draw: st.DrawFn) -> Scope | None:
    if draw(st.booleans()):
        return None
    texts: dict[str, str] = {}
    spans: dict[str, list[Span]] = {}
    for side in SIDES:
        text = draw(st.text(st.sampled_from(" abxy0123456789"), max_size=40)) + draw(
            st.sampled_from(("", " loan account", " test"))
        )
        texts[side] = text
        located = []
        for _ in range(draw(st.integers(0, 3)) if text else 0):
            start = draw(st.integers(0, len(text) - 1))
            end = draw(st.integers(start + 1, len(text)))
            located.append(Span(draw(st.sampled_from(KINDS)), start, end))
        spans[side] = located
    return Scope(
        texts=texts,
        spans=spans,
        models=tuple(draw(st.lists(st.sampled_from(MODELS), max_size=2))),
        customer=draw(st.none() | st.sampled_from(CUSTOMERS)),
    )


phases = st.sampled_from(tuple(Phase))


def run(
    rule_list: list[Rule],
    findings: dict[str, dict[str, int]],
    metrics: dict[str, float],
    phase: Phase,
    scope: Scope | None,
) -> Decision:
    return evaluate(
        PolicyDefinition(rules=rule_list),
        findings=findings,
        metrics=metrics,
        phase=phase,
        scope=scope,
    )


def effective(rule: Rule, scope: Scope | None) -> Outcome:
    """What one matched rule contributes: a redact with nothing located to
    replace (a score, or a replay without text) can only flag."""
    outcome = ACTION_OUTCOME[rule.action]
    if outcome == Outcome.REDACTED and not (
        isinstance(rule.when, SignalCondition) and rule.when.spans(scope, rule.unless)
    ):
        return Outcome.FLAGGED
    return outcome


def has_history(rule_list: list[Rule]) -> bool:
    return any(isinstance(rule.when, HistoryCondition) for rule in rule_list)


@given(definitions(), findings_maps, metrics_maps, phases, scopes())
def test_the_outcome_is_the_strongest_action_among_matched_rules(
    rule_list: list[Rule],
    findings: dict[str, dict[str, int]],
    metrics: dict[str, float],
    phase: Phase,
    scope: Scope | None,
) -> None:
    decision = run(rule_list, findings, metrics, phase, scope)
    by_id = {rule.id: rule for rule in rule_list}
    assert len(set(decision.matched)) == len(decision.matched)
    assert set(decision.matched) <= set(by_id)
    assert not set(decision.matched) & set(decision.deferred)

    contributed = [effective(by_id[rule_id], scope) for rule_id in decision.matched]
    assert decision.outcome == strongest(Outcome.ALLOWED, *contributed)
    # Redact and flag both stay on the record when both apply.
    if Outcome.REDACTED in contributed and Outcome.FLAGGED in contributed:
        assert {"redact", "flag"} <= decision.actions


def unflagged(findings: dict[str, dict[str, int]]) -> dict[str, dict[str, int]]:
    """Without flag-only and partial-check findings, the two that decide
    whether a call counts toward history; their order dependence is xfailed."""
    return {
        kind: places
        for kind, places in findings.items()
        if kind not in FLAG_ONLY and not kind.startswith("partially_checked.")
    }


@given(definitions(), findings_maps, metrics_maps, phases, scopes(), st.data())
def test_rule_order_does_not_change_the_outcome(
    rule_list: list[Rule],
    findings: dict[str, dict[str, int]],
    metrics: dict[str, float],
    phase: Phase,
    scope: Scope | None,
    data: st.DataObject,
) -> None:
    shuffled = data.draw(st.permutations(rule_list), label="order")
    first = run(rule_list, unflagged(findings), metrics, phase, scope)
    second = run(shuffled, unflagged(findings), metrics, phase, scope)
    assert first.outcome == second.outcome
    assert set(first.matched) == set(second.matched)
    assert first.suspend_hours == second.suspend_hours


@given(
    definitions(max_rules=3),
    st.sampled_from(("injection.possible", "partially_checked.injection")),
    st.sampled_from(("block", "suspend")),
    st.data(),
)
def test_rule_order_does_not_change_the_outcome_of_a_call_flagged_only_for_a_check(
    rule_list: list[Rule], finding: str, action: str, data: st.DataObject
) -> None:
    # A call flagged only for an injection hint or an unfinished check never
    # counts, unless another history rule happened to match first.
    rules_ = [
        *rule_list,
        Rule(
            id="check",
            action="flag",
            when=SignalCondition(signal="injection.possible")
            if finding in FLAG_ONLY
            else PartiallyCheckedCondition(detector="injection"),
        ),
        Rule(
            id="earlier",
            action="flag",
            when=HistoryCondition(outcome="refused", at_least=1, within_hours=24),
        ),
        Rule(
            id="later",
            action=action,
            hours=24,
            when=HistoryCondition(outcome="flagged", at_least=1, within_hours=24),
        ),
    ]
    findings = {finding: {"prompt": 1}}
    metrics = {history_key("refused", 24): 1.0}
    shuffled = data.draw(st.permutations(rules_), label="order")
    first = run(rules_, findings, metrics, Phase.RESPONSE, None)
    second = run(shuffled, findings, metrics, Phase.RESPONSE, None)
    assert (first.outcome, first.suspend_hours) == (second.outcome, second.suspend_hours)


@given(definitions(), rules("extra"), findings_maps, metrics_maps, phases, scopes())
def test_adding_a_rule_that_does_not_match_changes_nothing(
    rule_list: list[Rule],
    extra: Rule,
    findings: dict[str, dict[str, int]],
    metrics: dict[str, float],
    phase: Phase,
    scope: Scope | None,
) -> None:
    before = run(rule_list, findings, metrics, phase, scope)
    after = run([*rule_list, extra], findings, metrics, phase, scope)
    if "extra" in after.matched:
        return
    assert after.outcome == before.outcome
    assert after.matched == before.matched
    assert after.redact == before.redact


@given(
    definitions(),
    rules("extra", actions=("block", "suspend")),
    findings_maps,
    metrics_maps,
    phases,
    scopes(),
)
def test_adding_a_matching_block_rule_makes_the_call_blocked(
    rule_list: list[Rule],
    extra: Rule,
    findings: dict[str, dict[str, int]],
    metrics: dict[str, float],
    phase: Phase,
    scope: Scope | None,
) -> None:
    before = run(rule_list, findings, metrics, phase, scope)
    after = run([*rule_list, extra], findings, metrics, phase, scope)
    if extra.action in ("block", "suspend") and "extra" in after.matched:
        assert after.outcome == Outcome.BLOCKED
    assert rank(after.outcome) >= rank(before.outcome)


def spans_by_side(decision: Decision) -> dict[str, set[Span]]:
    return {side: set(spans) for side, spans in decision.redact.items()}


@given(
    definitions(max_rules=6).filter(bool),
    unlesses,
    findings_maps,
    metrics_maps,
    phases,
    scopes(),
    st.data(),
)
def test_an_exception_only_weakens_its_own_rule(
    rule_list: list[Rule],
    unless: Unless | None,
    findings: dict[str, dict[str, int]],
    metrics: dict[str, float],
    phase: Phase,
    scope: Scope | None,
    data: st.DataObject,
) -> None:
    k = data.draw(st.integers(0, len(rule_list) - 1), label="rule with the exception")
    without = list(rule_list)
    without[k] = rule_list[k].model_copy(update={"unless": None})
    excused = list(rule_list)
    excused[k] = rule_list[k].model_copy(update={"unless": unless})
    loose = run(without, findings, metrics, phase, scope)
    strict = run(excused, findings, metrics, phase, scope)

    own = rule_list[k].id
    for rule in rule_list:
        if rule.id != own and not isinstance(rule.when, HistoryCondition):
            assert (rule.id in loose.matched) == (rule.id in strict.matched)
    if own in strict.matched and not isinstance(rule_list[k].when, HistoryCondition):
        assert own in loose.matched
    for side, spans in spans_by_side(strict).items():
        assert spans <= spans_by_side(loose).get(side, set())
    if not has_history(rule_list):
        assert rank(strict.outcome) <= rank(loose.outcome)


@given(
    st.sampled_from(("redact", "block", "suspend", "cap")),
    st.sampled_from(sorted(FLAG_ONLY)),
    st.sampled_from(WHERE),
)
def test_a_rule_cannot_act_on_a_flag_only_finding(action: str, kind: str, where: str) -> None:
    with pytest.raises(ValidationError, match="can only be flagged"):
        Rule(
            id="r",
            action=action,
            when=SignalCondition(signal=kind, where=where),
            hours=24,
            max_tokens=100,
        )


flag_only_findings = st.dictionaries(
    st.sampled_from(sorted(FLAG_ONLY)),
    st.dictionaries(st.sampled_from(SIDES), st.integers(1, 4), min_size=1),
    min_size=1,
)


def assert_flag_only_adds_at_most_a_flag(
    rule_list: list[Rule],
    findings: dict[str, dict[str, int]],
    extra: dict[str, dict[str, int]],
    metrics: dict[str, float],
    phase: Phase,
    scope: Scope | None,
) -> None:
    findings = {kind: places for kind, places in findings.items() if kind not in FLAG_ONLY}
    before = run(rule_list, findings, metrics, phase, scope)
    after = run(rule_list, {**findings, **extra}, metrics, phase, scope)
    assert rank(after.outcome) <= max(rank(before.outcome), rank(Outcome.FLAGGED))
    assert after.suspend_hours == before.suspend_hours


@given(definitions(), findings_maps, flag_only_findings, metrics_maps, phases, scopes())
def test_a_flag_only_finding_adds_at_most_a_flag_without_history_rules(
    rule_list: list[Rule],
    findings: dict[str, dict[str, int]],
    extra: dict[str, dict[str, int]],
    metrics: dict[str, float],
    phase: Phase,
    scope: Scope | None,
) -> None:
    kept = [rule for rule in rule_list if not isinstance(rule.when, HistoryCondition)]
    assert_flag_only_adds_at_most_a_flag(kept, findings, extra, metrics, phase, scope)


@given(
    definitions(max_rules=4),
    st.sampled_from(("block", "suspend")),
    st.integers(1, 4),
    findings_maps,
    flag_only_findings,
    metrics_maps,
    phases,
    scopes(),
)
def test_a_flag_only_finding_never_produces_a_block_or_suspension(
    rule_list: list[Rule],
    action: str,
    at_least: int,
    findings: dict[str, dict[str, int]],
    extra: dict[str, dict[str, int]],
    metrics: dict[str, float],
    phase: Phase,
    scope: Scope | None,
) -> None:
    # The setting where it matters: the finding is flagged, and one more
    # flagged call completes a history count that blocks or suspends.
    advisory = Rule(id="advisory", action="flag", when=SignalCondition(signal="injection.possible"))
    history = Rule(
        id="history",
        action=action,
        hours=24,
        when=HistoryCondition(outcome="flagged", at_least=at_least, within_hours=24),
    )
    metrics = {**metrics, history_key("flagged", 24): float(at_least - 1)}
    extra = {"injection.possible": {"prompt": 1}, **extra}
    assert_flag_only_adds_at_most_a_flag(
        [*rule_list, advisory, history], findings, extra, metrics, phase, scope
    )
