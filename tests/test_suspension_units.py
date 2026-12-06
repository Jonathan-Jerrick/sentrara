"""A suspend rule proposes a suspension for a person to confirm unless the
company chose automatic suspension, and every starter template that suspends
asks a person."""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from app.modules.governance import engine
from app.modules.governance.rules import Outcome, Phase, PolicyDefinition, Rule, history_key
from app.modules.governance.templates import TEMPLATES

BLOCK = {
    "id": "b",
    "action": "block",
    "when": {"type": "signal", "signal": "injection.prompt", "where": "prompt"},
    "customer_message": "I can't help with that request here.",
}


def suspend(**extra: Any) -> dict[str, Any]:
    return {
        "id": "s",
        "action": "suspend",
        "hours": 24,
        "when": {"type": "history", "outcome": "blocked", "at_least": 3, "within_hours": 24},
        "customer_message": "This account is paused for 24 hours.",
        **extra,
    }


def policy(rules: list[dict[str, Any]]) -> Any:
    definition = {"rules": rules}
    return SimpleNamespace(
        id=uuid.uuid4(),
        name="stop",
        display_name="Stop",
        mode=engine.MODE_ENFORCE,
        definition=definition,
        version=2,
        enforced_version=2,
        enforced_definition=definition,
    )


def judge(rules: list[dict[str, Any]], before: int) -> engine.Verdict:
    stop = policy(rules)
    return engine.judge(
        [stop],
        findings={"injection.prompt": {"prompt": 1}},
        metrics={},
        phase=Phase.REQUEST,
        history={str(stop.id): {history_key("blocked", 24): float(before)}},
    )


def test_every_starter_template_that_suspends_asks_a_person_to_confirm() -> None:
    suspending = [
        (template["name"], rule)
        for template in TEMPLATES
        for rule in template["definition"]["rules"]
        if rule["action"] == "suspend"
    ]
    assert suspending, "no starter template suspends"
    for name, rule in suspending:
        assert rule.get("confirm") is True, name
        assert Rule.model_validate(rule).confirm is True, name


def test_a_stored_suspend_rule_written_before_the_choice_asks_a_person() -> None:
    assert Rule.model_validate(suspend()).confirm is True


def test_confirm_belongs_to_a_suspend_rule_only() -> None:
    with pytest.raises(ValidationError, match="only to a suspend rule"):
        Rule.model_validate({**BLOCK, "confirm": False})
    assert Rule.model_validate(suspend(confirm=False)).confirm is False


def test_reaching_the_count_carries_the_rule_so_the_gateway_can_propose() -> None:
    verdict = judge([BLOCK, suspend()], before=2)
    assert verdict.outcome == Outcome.BLOCKED
    assert verdict.suspend_hours == 24
    assert verdict.suspend_rule is not None
    assert verdict.suspend_rule.confirm is True
    assert verdict.suspend_version == 2
    # A proposal has not suspended anyone, so the customer hears the block's words.
    assert verdict.message == "I can't help with that request here."


def test_under_the_count_nothing_is_proposed() -> None:
    verdict = judge([BLOCK, suspend()], before=1)
    assert verdict.blocked
    assert verdict.suspend_hours is None
    assert verdict.suspend_rule is None


def test_a_proposal_never_shows_the_suspension_message_even_alone() -> None:
    quiet = {**BLOCK, "customer_message": ""}
    assert judge([quiet, suspend()], before=2).message is None
    assert judge([quiet, suspend(confirm=False)], before=2).message == (
        "This account is paused for 24 hours."
    )


def test_stop_prompt_injection_points_blocked_customers_to_support() -> None:
    stop = next(t for t in TEMPLATES if t["name"] == "stop-prompt-injection")
    definition = PolicyDefinition.model_validate(stop["definition"])
    block = next(r for r in definition.rules if r.id == "injection-in-request")
    assert block.customer_message == (
        "I can't help with that request here. If you'd like to raise a complaint, please "
        "contact our support team."
    )


def test_a_suspend_rule_on_a_finding_carries_its_rule_too() -> None:
    """Not every suspend rule counts history: one on a finding reaches it on one call."""
    on_secret = {
        "id": "s",
        "action": "suspend",
        "hours": 2,
        "when": {"type": "signal", "signal": "injection.prompt", "where": "prompt"},
    }
    verdict = judge([on_secret], before=0)
    assert verdict.suspend_hours == 2
    assert verdict.suspend_rule is not None
    assert verdict.suspend_rule.confirm is True
