"""Policy evaluation at its edges: equal values, defaults, every rule judged after
one is skipped, what a decision records, and how its JSON reads."""

from __future__ import annotations

from typing import Any

import pytest

from app.modules.detect.base import Span
from app.modules.governance.rules import (
    Decision,
    GroundednessCondition,
    HistoryCondition,
    MetricCondition,
    Outcome,
    PartiallyCheckedCondition,
    Phase,
    PolicyDefinition,
    Scope,
    SignalCondition,
    evaluate,
    rank,
    strongest,
)


def policy(*rules: dict[str, Any]) -> PolicyDefinition:
    return PolicyDefinition.model_validate({"rules": list(rules)})


def rule(rule_id: str, action: str, when: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"id": rule_id, "action": action, "when": when, **extra}


ALWAYS = {"type": "always"}
SECRET = {"type": "signal", "signal": "secret.*", "where": "prompt"}
PARTIAL = {"type": "partially_checked"}


def test_an_unknown_outcome_ranks_as_allowed() -> None:
    assert rank("something-new") == 0
    assert strongest("something-new", Outcome.ALLOWED) == "something-new"


def test_a_matched_partial_check_is_recorded_and_never_counts() -> None:
    decision = evaluate(
        policy(rule("partial", "flag", PARTIAL)),
        findings={"partially_checked.injection": {"prompt": 1}},
        metrics={},
    )
    assert decision.kinds == {"partially_checked"}
    assert decision.partial_only is True
    assert decision.counts is False
    assert decision.as_json() == {
        "outcome": "flagged",
        "matched": ["partial"],
        "deferred": [],
        "actions": ["flag"],
        "partial_only": True,
    }


def test_an_advisory_flag_says_so_in_its_json() -> None:
    decision = evaluate(
        policy(
            rule("maybe", "flag", {"type": "signal", "signal": "injection.possible"}),
            rule("later", "flag", {"type": "groundedness", "below": 0.5}),
        ),
        findings={"injection.possible": {"prompt": 1}},
        metrics={},
        phase=Phase.RESPONSE,
    )
    assert decision.as_json() == {
        "outcome": "flagged",
        "matched": ["maybe"],
        "deferred": ["later"],
        "actions": ["flag"],
        "advisory_only": True,
    }


def test_a_redaction_with_nothing_located_is_recorded_as_a_flag() -> None:
    decision = evaluate(
        policy(rule("strip", "redact", SECRET)),
        findings={"secret.groq_key": {"prompt": 1}},
        metrics={},
        phase=Phase.REQUEST,
    )
    assert decision.actions == {"flag"}


def test_a_weaker_match_after_a_block_leaves_the_call_counting_as_blocked() -> None:
    decision = evaluate(
        policy(rule("block", "block", ALWAYS), rule("flag", "flag", ALWAYS)),
        findings={},
        metrics={},
    )
    assert decision.counted == Outcome.BLOCKED
    assert decision.counts is True


def test_only_suspend_and_cap_rules_set_hours_and_caps() -> None:
    decision = evaluate(
        policy(rule("b", "block", ALWAYS, hours=5, max_tokens=50)),
        findings={},
        metrics={},
        phase=Phase.REQUEST,
    )
    assert decision.suspend_hours is None
    assert decision.cap_tokens is None


def test_a_one_hour_suspension_is_kept_and_the_first_of_equal_ones_decides() -> None:
    one = evaluate(
        policy(rule("s", "suspend", ALWAYS, hours=1)), findings={}, metrics={}, phase=Phase.REQUEST
    )
    assert one.suspend_hours == 1
    tied = evaluate(
        policy(
            rule("now", "suspend", ALWAYS, hours=24, confirm=False),
            rule("ask", "suspend", ALWAYS, hours=24),
        ),
        findings={},
        metrics={},
        phase=Phase.REQUEST,
    )
    # Equal lengths: the first rule's `confirm` decides between suspending and proposing.
    assert tied.suspend_rule is not None
    assert tied.suspend_rule.id == "now"


def test_every_rule_is_judged_after_one_is_skipped() -> None:
    deferred_first = evaluate(
        policy(
            rule(
                "costly", "flag", {"type": "metric", "metric": "cost_usd", "op": "gt", "value": 1}
            ),
            rule("secret", "block", SECRET),
        ),
        findings={"secret.groq_key": {"prompt": 1}},
        metrics={},
        phase=Phase.REQUEST,
    )
    assert deferred_first.matched == ["secret"]

    inline_first = evaluate(
        policy(
            rule("secret", "block", SECRET),
            rule("grounded", "flag", {"type": "groundedness", "below": 0.5}),
        ),
        findings={"secret.groq_key": {"prompt": 1}},
        metrics={"groundedness": 0.1},
        phase=Phase.BACKGROUND,
    )
    assert inline_first.matched == ["grounded"]

    excused_first = evaluate(
        policy(
            rule("vip", "block", ALWAYS, unless={"customers": ["c-1"]}), rule("all", "flag", ALWAYS)
        ),
        findings={},
        metrics={},
        scope=Scope(customer="c-1"),
    )
    assert excused_first.matched == ["all"]

    history = {"type": "history", "outcome": "blocked", "at_least": 1, "within_hours": 24}
    innocent_first = evaluate(
        policy(rule("susp", "suspend", history, hours=24), rule("hist", "flag", history)),
        findings={},
        metrics={"history.blocked.24": 3},
        phase=Phase.REQUEST,
    )
    assert innocent_first.matched == ["hist"]


def test_an_exception_does_nothing_when_there_is_no_live_scope() -> None:
    # A preview replays counts with no scope; the rule still applies there.
    decision = evaluate(
        policy(rule("b", "block", ALWAYS, unless={"models": ["m"]})), findings={}, metrics={}
    )
    assert decision.matched == ["b"]


def test_a_wildcard_matches_everything_and_a_family_only_its_own() -> None:
    every = SignalCondition(signal="*")
    assert every.matches({"pii.email": {"prompt": 1}}) is True
    family = SignalCondition(signal="secret.*")
    assert family.matches({"secretish.thing": {"prompt": 1}}) is False
    assert family.matches({"spam.thing": {"prompt": 1}}) is False


def test_located_counts_add_up_across_kinds_and_skip_missing_sides() -> None:
    condition = SignalCondition(signal="pii.*", where="any")
    scope = Scope(
        texts={"prompt": "a b"},
        spans={"prompt": [Span("pii.email", 0, 1), Span("pii.phone", 2, 3)]},
    )
    findings = {"pii.email": {"prompt": 1}, "pii.phone": {"prompt": 1}, "pii.pan": {"response": 2}}
    # Two located on the prompt, and the response's count as the detector gave it.
    assert condition.count(findings, scope) == 4
    assert condition.spans(scope, None) == {
        "prompt": [Span("pii.email", 0, 1), Span("pii.phone", 2, 3)]
    }


@pytest.mark.parametrize(
    ("condition", "metrics", "hit"),
    [
        (MetricCondition(metric="cost_usd", op="gte", value=1), {"cost_usd": 1.0}, True),
        (GroundednessCondition(below=0.5), {"groundedness": 0.5}, False),
        (HistoryCondition(at_least=1, within_hours=24), {}, False),
        (HistoryCondition(at_least=2, within_hours=24), {"history.blocked.24": 1}, False),
    ],
)
def test_conditions_on_their_boundaries(
    condition: Any, metrics: dict[str, float], hit: bool
) -> None:
    assert condition.matches(metrics) is hit


def test_coverage_is_judged_before_the_call() -> None:
    assert MetricCondition(metric="coverage", op="lt", value=1).phase() == Phase.REQUEST


@pytest.mark.parametrize(
    ("condition", "findings", "hit"),
    [
        (
            PartiallyCheckedCondition(where="prompt"),
            {"partially_checked.pii": {"response": 1}},
            False,
        ),
        (PartiallyCheckedCondition(), {"partially_checked.pii": {"response": 1}}, True),
        (
            PartiallyCheckedCondition(detector="injection", where="prompt", turn="newest"),
            {"partially_checked.injection.newest": {"prompt": 1}},
            True,
        ),
        (
            PartiallyCheckedCondition(where="response"),
            {"partially_checked.pii": {"prompt": 1}},
            False,
        ),
        (PartiallyCheckedCondition(), {"partially_checked.pii": {"prompt": 0}}, False),
        (
            PartiallyCheckedCondition(detector="pii"),
            {"partially_checked.pii_model": {"prompt": 1}},
            False,
        ),
    ],
)
def test_partial_checks_by_side_detector_and_turn(
    condition: PartiallyCheckedCondition, findings: dict[str, dict[str, int]], hit: bool
) -> None:
    assert condition.matches(findings) is hit


def test_an_allowed_decision_has_no_extra_flags() -> None:
    assert Decision().as_json() == {
        "outcome": "allowed",
        "matched": [],
        "deferred": [],
        "actions": [],
    }
