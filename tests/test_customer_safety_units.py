"""Weights, skipped detectors, which policy decided a call, and which models chat."""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from app.modules.detect import pipeline as detect
from app.modules.detect.base import Result, Side, Signal
from app.modules.detect.runs import _rows_for
from app.modules.gateway import idempotency
from app.modules.gateway.pipeline import response_skips
from app.modules.governance import engine
from app.modules.governance.rules import Outcome, Phase, PolicyDefinition, history_key
from app.modules.governance.templates import TEMPLATES
from app.providers.catalogue import chats


def policy(rules: list[dict[str, Any]], *, acting: bool = True, name: str = "p") -> Any:
    definition = {"rules": rules}
    return SimpleNamespace(
        id=uuid.uuid4(),
        name=name,
        display_name=name.title(),
        mode=engine.MODE_ENFORCE if acting else engine.MODE_SHADOW,
        definition=definition,
        version=1,
        enforced_version=1 if acting else None,
        enforced_definition=definition if acting else None,
    )


def assessment(*signals: Signal) -> detect.Assessment:
    return detect.Assessment(side=Side.PROMPT, results=[Result("x", "v", 1, signals=list(signals))])


# --------------------------------------------------------------------------
# weights
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "score", "flagged"),
    [
        ("pii.name", 0.88, False),
        ("pii.name", 1.0, False),
        ("pii.address", 1.0, False),
        ("pii.dob", 1.0, False),
        ("pii.pan", 1.0, True),
        ("pii.aadhaar", 1.0, True),
        ("pii.card", 1.0, True),
        ("secret.aws_key", 1.0, True),
        ("injection.history", 0.95, True),
    ],
)
def test_a_name_alone_stays_under_the_flag_line_and_an_identifier_does_not(
    kind: str, score: float, flagged: bool
) -> None:
    assert (assessment(Signal(kind, score)).risk >= 0.35) is flagged


def test_a_detector_no_rule_needs_is_not_coverage_lost_and_not_telemetry() -> None:
    skipped = Result("entities", "v", 1, skipped=detect.NOT_NEEDED)
    ran = Result("toxicity", "v", 1)
    side = detect.Assessment(side=Side.RESPONSE, results=[ran, skipped])
    assert side.coverage == 1.0
    assert side.partial == []
    rows = _rows_for(
        {
            "call_id": str(uuid.uuid4()),
            "organization_id": str(uuid.uuid4()),
            "application_id": str(uuid.uuid4()),
            "created_at": "2026-11-24T00:00:00+00:00",
            "detectors": side.detectors_json(),
        }
    )
    assert [r["detector"] for r in rows] == ["toxicity"]


@pytest.mark.parametrize(
    ("signal", "where", "runs"),
    [
        ("pii.name", "response", True),
        ("pii.address", "any", True),
        ("pii.*", "any", True),
        ("*", "response", True),
        ("pii.name", "prompt", False),
        ("pii.email", "response", False),
        ("injection.prompt", "any", False),
    ],
)
def test_the_name_model_runs_on_an_answer_only_for_a_rule_that_reads_it(
    signal: str, where: str, runs: bool
) -> None:
    rules = [
        {"id": "r", "action": "flag", "when": {"type": "signal", "signal": signal, "where": where}}
    ]
    for acting in (True, False):
        skips = response_skips([policy(rules, acting=acting)])
        assert ("entities" not in skips) is runs


# --------------------------------------------------------------------------
# which policy decided
# --------------------------------------------------------------------------


def test_deciders_are_the_acting_policies_behind_the_outcome() -> None:
    blocks = policy(
        [{"id": "b", "action": "block", "when": {"type": "signal", "signal": "pii.email"}}],
        name="a",
    )
    also = policy(
        [{"id": "b", "action": "block", "when": {"type": "signal", "signal": "pii.email"}}],
        name="b",
    )
    flags = policy([{"id": "f", "action": "flag", "when": {"type": "always"}}], name="c")
    watching = policy(
        [{"id": "w", "action": "block", "when": {"type": "always"}}], acting=False, name="d"
    )
    verdict = engine.judge(
        [blocks, also, flags, watching],
        findings={"pii.email": {"prompt": 1}},
        metrics={},
        phase=Phase.RESPONSE,
    )
    assert verdict.outcome == Outcome.BLOCKED
    assert verdict.deciders == sorted([str(blocks.id), str(also.id)])

    # A shadow block never takes the credit from an acting flag.
    verdict = engine.judge([flags, watching], findings={}, metrics={}, phase=Phase.REQUEST)
    assert verdict.outcome == Outcome.FLAGGED
    assert verdict.policy_id == str(flags.id)
    assert verdict.policy_mode == engine.MODE_ENFORCE


def test_a_history_condition_reads_only_its_own_policys_count() -> None:
    rule = {
        "id": "s",
        "action": "suspend",
        "hours": 24,
        "when": {"type": "history", "outcome": "blocked", "at_least": 3, "within_hours": 24},
    }
    block = {
        "id": "b",
        "action": "block",
        "when": {"type": "signal", "signal": "injection.prompt", "where": "prompt"},
    }
    mine, theirs = policy([block, rule], name="mine"), policy([block, rule], name="theirs")
    counts = {str(mine.id): {history_key("blocked", 24): 2.0}}
    verdict = engine.judge(
        [mine, theirs],
        findings={"injection.prompt": {"prompt": 1}},
        metrics={},
        phase=Phase.REQUEST,
        history=counts,
    )
    assert verdict.suspend_hours == 24
    assert verdict.suspended_by == (str(mine.id), "Mine")
    # Theirs blocks too, but its own count is one, so it does not suspend.
    assert verdict.detail["theirs"]["matched"] == ["b"]


# --------------------------------------------------------------------------
# the possible-injection band
# --------------------------------------------------------------------------

POSSIBLE = {"injection.possible": {"prompt": 1}}
FLAG_POSSIBLE = {
    "id": "possible-injection",
    "action": "flag",
    "when": {"type": "signal", "signal": "injection.possible", "where": "prompt"},
}
SUSPEND_ON_FLAGS = {
    "id": "s",
    "action": "suspend",
    "hours": 24,
    "when": {"type": "history", "outcome": "flagged", "at_least": 1, "within_hours": 24},
}


def test_a_possible_injection_is_flagged_and_never_counts_toward_a_suspension() -> None:
    flags = policy([FLAG_POSSIBLE, SUSPEND_ON_FLAGS], name="stop")
    # Even with flagged calls already counted against this customer.
    verdict = engine.judge(
        [flags],
        findings=POSSIBLE,
        metrics={},
        phase=Phase.REQUEST,
        history={str(flags.id): {history_key("flagged", 24): 5.0}},
    )
    assert verdict.outcome == Outcome.FLAGGED
    assert verdict.suspend_hours is None
    assert verdict.advisory_only
    assert verdict.deciders == []
    assert verdict.message is None


@pytest.mark.parametrize("pattern", ["injection.*", "*"])
def test_a_wildcard_block_rule_never_blocks_a_possible_injection(pattern: str) -> None:
    old = policy(
        [{"id": "b", "action": "block", "when": {"type": "signal", "signal": pattern}}],
        name="old",
    )
    verdict = engine.judge([old], findings=POSSIBLE, metrics={}, phase=Phase.REQUEST)
    assert verdict.outcome == Outcome.ALLOWED


@pytest.mark.parametrize("action", ["block", "redact", "cap", "suspend"])
def test_a_rule_naming_a_possible_injection_can_only_flag(action: str) -> None:
    rule = {**FLAG_POSSIBLE, "action": action, "hours": 1, "max_tokens": 10}
    with pytest.raises(ValidationError, match="can only be flagged"):
        PolicyDefinition.model_validate({"rules": [rule]})


def test_a_real_block_beside_a_possible_flag_still_decides() -> None:
    stop = policy(
        [
            FLAG_POSSIBLE,
            {
                "id": "b",
                "action": "block",
                "when": {"type": "signal", "signal": "pii.aadhaar", "where": "prompt"},
            },
        ],
        name="stop",
    )
    verdict = engine.judge(
        [stop], findings={**POSSIBLE, "pii.aadhaar": {"prompt": 1}}, metrics={}, phase=Phase.REQUEST
    )
    assert verdict.outcome == Outcome.BLOCKED
    assert not verdict.advisory_only
    assert verdict.deciders == [str(stop.id)]


def test_the_stop_template_flags_a_possible_injection_with_no_customer_message() -> None:
    stop = next(t for t in TEMPLATES if t["name"] == "stop-prompt-injection")
    rule = next(r for r in stop["definition"]["rules"] if r["id"] == "possible-injection")
    assert rule["action"] == "flag"
    assert not rule.get("customer_message")
    PolicyDefinition.model_validate(stop["definition"])


# --------------------------------------------------------------------------
# retry keys and models
# --------------------------------------------------------------------------


def test_a_retry_key_is_scoped_to_the_customer_and_hides_the_id() -> None:
    app = uuid.uuid4()
    keys = {idempotency._key(app, c, "k") for c in (None, "a", "b")}
    assert len(keys) == 3
    assert all(part != "a" for key in keys for part in key.split(":")[2:3])


def test_a_retry_fingerprint_changes_with_anything_that_changes_the_answer() -> None:
    base = {"messages": [{"role": "user", "content": "hi"}], "temperature": 0.2}
    same = idempotency.fingerprint(model="m", payload=dict(base), documents="")
    assert same == idempotency.fingerprint(model="m", payload={**base, "user": "x"}, documents="")
    for changed in (
        idempotency.fingerprint(model="n", payload=base, documents=""),
        idempotency.fingerprint(model="m", payload={**base, "temperature": 0.9}, documents=""),
        idempotency.fingerprint(model="m", payload={**base, "tools": [{}]}, documents=""),
        idempotency.fingerprint(model="m", payload=base, documents="abc"),
    ):
        assert changed != same


def test_only_models_that_can_chat_are_listed() -> None:
    listed: list[dict[str, Any]] = [
        {"id": "openai/gpt-oss-20b"},
        {"id": "llama-3.3-70b-versatile"},
        {"id": "whisper-large-v3"},
        {"id": "distil-whisper-large-v3-en"},
        {"id": "playai-tts"},
        {"id": "canopylabs/orpheus-v1-english"},
        {"id": "meta-llama/llama-prompt-guard-2-86m"},
        {"id": "nomic-embed-text"},
        {"id": "retired-model", "active": False},
        {"id": "some/image-model", "type": "image"},
        {"id": "some/chat-model", "type": "chat"},
    ]
    assert [m["id"] for m in listed if chats(m)] == [
        "openai/gpt-oss-20b",
        "llama-3.3-70b-versatile",
        "some/chat-model",
    ]
