"""Policy evaluation. Pure, so these are the cheap tests worth having a lot of."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from app.modules.governance.rules import (
    Outcome,
    Phase,
    PolicyDefinition,
    evaluate,
    history_key,
    strongest,
)


def policy(*rules: dict[str, Any]) -> PolicyDefinition:
    return PolicyDefinition.model_validate({"rules": list(rules)})


SECRET_IN_PROMPT = {
    "id": "secret-in-prompt",
    "action": "block",
    "when": {"type": "signal", "signal": "secret.*", "where": "prompt"},
}
EMAIL_IN_RESPONSE = {
    "id": "email-out",
    "action": "flag",
    "when": {"type": "signal", "signal": "pii.email", "where": "response"},
}
EXPENSIVE = {
    "id": "expensive",
    "action": "flag",
    "when": {"type": "metric", "metric": "cost_usd", "op": "gt", "value": 0.05},
}


def test_a_family_wildcard_matches_every_kind_beneath_it() -> None:
    decision = evaluate(
        policy(SECRET_IN_PROMPT),
        findings={"secret.groq_key": {"prompt": 1}},
        metrics={},
        phase=Phase.REQUEST,
    )
    assert decision.outcome == Outcome.BLOCKED
    assert decision.matched == ["secret-in-prompt"]


def test_a_finding_on_the_wrong_side_does_not_match() -> None:
    decision = evaluate(
        policy(SECRET_IN_PROMPT),
        findings={"secret.groq_key": {"response": 1}},
        metrics={},
        phase=Phase.REQUEST,
    )
    assert decision.outcome == Outcome.ALLOWED
    assert decision.matched == []


def test_a_response_rule_is_deferred_at_request_time_not_cleared() -> None:
    """ "Did not fire" and "could not be judged yet" must stay distinguishable,
    or a policy looks clean in preview and blocks on the first live call."""
    decision = evaluate(
        policy(EMAIL_IN_RESPONSE, EXPENSIVE),
        findings={"pii.email": {"response": 3}},
        metrics={"cost_usd": 1.0},
        phase=Phase.REQUEST,
    )
    assert decision.matched == []
    assert decision.deferred == ["email-out", "expensive"]


def test_every_rule_is_evaluated_not_just_the_first_to_match() -> None:
    decision = evaluate(
        policy(EMAIL_IN_RESPONSE, EXPENSIVE),
        findings={"pii.email": {"response": 1}},
        metrics={"cost_usd": 0.5},
        phase=Phase.RESPONSE,
    )
    assert sorted(decision.matched) == ["email-out", "expensive"]


def test_min_count_holds_back_a_single_incidental_match() -> None:
    rule = {
        "id": "many-emails",
        "action": "flag",
        "when": {"type": "signal", "signal": "pii.email", "min_count": 5},
    }
    findings = {"pii.email": {"response": 4}}
    assert evaluate(policy(rule), findings=findings, metrics={}).matched == []

    findings = {"pii.email": {"response": 3, "prompt": 2}}
    assert evaluate(policy(rule), findings=findings, metrics={}).matched == ["many-emails"]


def test_a_missing_metric_never_matches() -> None:
    """A call with no price in the table must not read as costing zero."""
    decision = evaluate(policy(EXPENSIVE), findings={}, metrics={})
    assert decision.matched == []


@pytest.mark.parametrize(
    ("op", "value", "expected"),
    [("gt", 0.05, True), ("gt", 0.1, False), ("lte", 0.1, True), ("lt", 0.1, False)],
)
def test_metric_operators(op: str, value: float, expected: bool) -> None:
    rule = {
        "id": "r",
        "action": "flag",
        "when": {"type": "metric", "metric": "cost_usd", "op": op, "value": value},
    }
    matched = evaluate(policy(rule), findings={}, metrics={"cost_usd": 0.1}).matched
    assert bool(matched) is expected


def test_block_beats_flag_within_one_policy() -> None:
    decision = evaluate(
        policy(SECRET_IN_PROMPT, EMAIL_IN_RESPONSE),
        findings={"secret.openai_key": {"prompt": 1}, "pii.email": {"response": 1}},
        metrics={},
    )
    assert decision.outcome == Outcome.BLOCKED


def test_strongest_picks_the_worst_outcome() -> None:
    assert strongest("allowed", "flagged") == "flagged"
    assert strongest("flagged", "blocked", "allowed") == "blocked"
    assert strongest() == "allowed"


def test_an_unknown_field_in_a_definition_is_rejected() -> None:
    """Silently ignoring a typo'd key is how a rule that never fires ships."""
    with pytest.raises(ValidationError):
        PolicyDefinition.model_validate({"rules": [], "ruels": []})


def test_a_rule_id_must_be_referenceable() -> None:
    with pytest.raises(ValidationError):
        policy({"id": "Not An Id", "action": "flag", "when": {"type": "signal", "signal": "*"}})


# --------------------------------------------------------------------------
# groundedness: judged after the answer has gone
# --------------------------------------------------------------------------


def test_a_groundedness_rule_waits_for_the_background_phase() -> None:
    definition = PolicyDefinition.model_validate(
        {
            "rules": [
                {
                    "id": "ungrounded",
                    "action": "flag",
                    "when": {"type": "groundedness", "below": 0.5},
                },
                {"id": "names", "action": "flag", "when": {"type": "signal", "signal": "pii.name"}},
            ]
        }
    )
    findings = {"pii.name": {"response": 1}}

    inline = evaluate(definition, findings=findings, metrics={}, phase=Phase.RESPONSE)
    assert inline.deferred == ["ungrounded"]
    assert inline.matched == ["names"]

    later = evaluate(
        definition, findings=findings, metrics={"groundedness": 0.2}, phase=Phase.BACKGROUND
    )
    # Only the background rule: the other was judged inline already.
    assert later.matched == ["ungrounded"]
    assert later.outcome == "flagged"
    supported = evaluate(
        definition, findings={}, metrics={"groundedness": 0.8}, phase=Phase.BACKGROUND
    )
    assert supported.matched == []


def test_a_partially_checked_rule_can_name_a_detector_and_a_side() -> None:
    definition = PolicyDefinition.model_validate(
        {
            "rules": [
                {"id": "any", "action": "flag", "when": {"type": "partially_checked"}},
                {
                    "id": "injection-request",
                    "action": "block",
                    "when": {
                        "type": "partially_checked",
                        "detector": "injection",
                        "where": "prompt",
                    },
                },
            ]
        }
    )
    unchecked = {"partially_checked.injection": {"prompt": 1}}
    early = evaluate(definition, findings=unchecked, metrics={}, phase=Phase.REQUEST)
    # The prompt-side rule can refuse before the provider is paid.
    assert early.matched == ["injection-request"]
    assert early.outcome == Outcome.BLOCKED

    other = {"partially_checked.entities": {"prompt": 1}}
    later = evaluate(definition, findings=other, metrics={}, phase=Phase.RESPONSE)
    assert later.matched == ["any"]
    assert evaluate(definition, findings={}, metrics={}, phase=Phase.RESPONSE).matched == []


SUSPEND_AFTER_3: dict[str, Any] = {
    "id": "repeat",
    "action": "suspend",
    "hours": 24,
    "when": {"type": "history", "outcome": "blocked", "at_least": 3, "within_hours": 24},
}


BLOCK_INJECTION = {
    "id": "block",
    "action": "block",
    "when": {"type": "signal", "signal": "injection.prompt", "where": "prompt"},
}
ATTACK = {"injection.prompt": {"prompt": 1}}


@pytest.mark.parametrize(("before", "fires"), [(0, False), (1, False), (2, True), (9, True)])
def test_the_block_that_reaches_the_count_is_the_one_that_suspends(
    before: int, fires: bool
) -> None:
    decision = evaluate(
        policy(BLOCK_INJECTION, SUSPEND_AFTER_3),
        findings=ATTACK,
        metrics={history_key("blocked", 24): float(before)},
        phase=Phase.REQUEST,
    )
    assert decision.outcome == Outcome.BLOCKED
    assert decision.suspend_hours == (24 if fires else None)


@pytest.mark.parametrize("before", [3, 9])
def test_an_innocent_message_after_the_count_never_suspends(before: int) -> None:
    decision = evaluate(
        policy(BLOCK_INJECTION, SUSPEND_AFTER_3),
        findings={},
        metrics={history_key("blocked", 24): float(before)},
        phase=Phase.REQUEST,
    )
    assert decision.outcome == Outcome.ALLOWED
    assert decision.suspend_hours is None


def test_a_suspension_cannot_count_refused_calls() -> None:
    with pytest.raises(ValueError, match="refused"):
        PolicyDefinition.model_validate(
            {
                "rules": [
                    {
                        **SUSPEND_AFTER_3,
                        "when": {**SUSPEND_AFTER_3["when"], "outcome": "refused"},
                    }
                ]
            }
        )


def test_history_in_another_window_or_outcome_does_not_count() -> None:
    decision = evaluate(
        policy(BLOCK_INJECTION, SUSPEND_AFTER_3),
        findings={},
        metrics={history_key("blocked", 1): 5.0, history_key("flagged", 24): 5.0},
        phase=Phase.REQUEST,
    )
    assert decision.outcome == Outcome.ALLOWED


def test_the_longest_suspension_and_the_shortest_cap_win() -> None:
    decision = evaluate(
        policy(
            {"id": "a", "action": "suspend", "hours": 2, "when": {"type": "always"}},
            {"id": "b", "action": "suspend", "hours": 48, "when": {"type": "always"}},
            {"id": "c", "action": "cap", "max_tokens": 300, "when": {"type": "always"}},
            {"id": "d", "action": "cap", "max_tokens": 80, "when": {"type": "always"}},
        ),
        findings={},
        metrics={},
        phase=Phase.REQUEST,
    )
    assert decision.suspend_hours == 48
    assert decision.cap_tokens == 80


def test_a_cap_alone_lets_the_call_through() -> None:
    decision = evaluate(
        policy({"id": "c", "action": "cap", "max_tokens": 50, "when": {"type": "always"}}),
        findings={},
        metrics={},
        phase=Phase.REQUEST,
    )
    assert decision.outcome == Outcome.ALLOWED
    assert decision.cap_tokens == 50


@pytest.mark.parametrize(
    "rule",
    [
        {"id": "s", "action": "suspend", "when": {"type": "always"}},
        {"id": "c", "action": "cap", "when": {"type": "always"}},
        # An answer-side condition is known only after the answer is written.
        {
            "id": "c",
            "action": "cap",
            "max_tokens": 50,
            "when": {"type": "signal", "signal": "pii.email", "where": "response"},
        },
        {
            "id": "h",
            "action": "block",
            "when": {"type": "history", "at_least": 0, "within_hours": 24},
        },
    ],
)
def test_suspend_cap_and_history_rules_are_checked_when_saved(rule: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        policy(rule)
