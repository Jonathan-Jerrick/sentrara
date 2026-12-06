"""The token optimisations and the usage split, on message lists."""

from __future__ import annotations

import copy
import uuid
from typing import Any

from app.modules.gateway import optimise

SYSTEM = {"role": "system", "content": "You are the lending assistant."}
LATEST = {"role": "user", "content": "what is my EMI"}
PASSAGE = "Foreclosure charges are 2% of the outstanding principal after 12 months."


def turn(role: str, words: int) -> dict[str, Any]:
    return {"role": role, "content": " ".join(["word"] * words)}


def test_apportioning_never_creates_or_loses_a_token() -> None:
    for tokens in (0, 1, 7, 101, 9_999):
        parts = optimise.apportion(tokens, {"system": 3, "history": 3, "latest": 3, "documents": 1})
        assert sum(parts.values()) == tokens


def test_usage_by_reason_sums_to_the_providers_counts() -> None:
    messages = [SYSTEM, turn("user", 30), turn("assistant", 30), LATEST]
    parts = optimise.usage_by_reason(
        messages, [], tokens_in=123, tokens_out=40, tokens_reasoning=15
    )
    assert parts["system"] + parts["history"] + parts["latest"] + parts["documents"] == 123
    assert (parts["output"], parts["reasoning"]) == (25, 15)
    assert parts["history"] > parts["latest"] > 0


def test_a_passage_inside_a_message_counts_as_documents() -> None:
    messages = [{"role": "user", "content": f"{PASSAGE}\nwhat is my EMI"}]
    chars = optimise.reason_chars(messages, [PASSAGE])
    assert chars["documents"] == len(PASSAGE)
    assert chars["latest"] == len("\nwhat is my EMI")


def test_trimming_keeps_the_system_prompt_and_the_latest_turns() -> None:
    old, recent = turn("user", 400), turn("assistant", 20)
    messages = [SYSTEM, old, turn("assistant", 400), recent, LATEST]
    removed = optimise.trim_history(messages, budget_tokens=50)
    assert messages == [SYSTEM, recent, LATEST]
    assert removed == 2 * len(old["content"])


def test_trimming_within_budget_changes_nothing() -> None:
    messages = [SYSTEM, turn("user", 5), turn("assistant", 5), LATEST]
    before = copy.deepcopy(messages)
    assert optimise.trim_history(messages, budget_tokens=1_000) == 0
    assert messages == before


def test_trimming_never_leaves_a_tool_result_without_its_call() -> None:
    call: dict[str, Any] = {
        "role": "assistant",
        "content": " ".join(["x"] * 400),
        "tool_calls": [{"id": "1"}],
    }
    result: dict[str, Any] = {"role": "tool", "content": "42", "tool_call_id": "1"}
    messages: list[dict[str, Any]] = [SYSTEM, call, result, LATEST]
    optimise.trim_history(messages, budget_tokens=10)
    assert messages == [SYSTEM, LATEST]


def test_a_passage_sent_twice_is_sent_once() -> None:
    messages = [
        {"role": "system", "content": f"Policy: {PASSAGE}"},
        {"role": "user", "content": f"Again: {PASSAGE} what is my EMI"},
    ]
    removed = optimise.dedupe_passages(messages, [PASSAGE])
    assert removed == len(PASSAGE)
    assert messages[0]["content"] == f"Policy: {PASSAGE}"
    assert PASSAGE not in messages[1]["content"]


def test_short_phrases_are_not_treated_as_passages() -> None:
    messages = [{"role": "user", "content": "EMI? EMI?"}]
    assert optimise.dedupe_passages(messages, ["EMI?"]) == 0


def test_the_answer_ceiling_lowers_but_never_raises() -> None:
    none: dict[str, Any] = {}
    assert optimise.cap_answer(none, 600) is True
    assert none["max_tokens"] == 600
    larger = {"max_tokens": 4_000}
    assert optimise.cap_answer(larger, 600) is True
    assert larger["max_tokens"] == 600
    smaller = {"max_tokens": 100}
    assert optimise.cap_answer(smaller, 600) is False
    assert smaller["max_tokens"] == 100
    newer = {"max_completion_tokens": 9_000}
    assert optimise.cap_answer(newer, 600) is True
    assert newer == {"max_completion_tokens": 600}
    assert optimise.cap_answer({}, 0) is False


def test_reasoning_effort_is_set_only_for_reasoning_models_that_did_not_choose() -> None:
    chose = {"reasoning_effort": "high"}
    assert optimise.default_reasoning(chose, "openai/gpt-oss-20b") is False
    assert chose["reasoning_effort"] == "high"
    unset: dict[str, Any] = {}
    assert optimise.default_reasoning(unset, "openai/gpt-oss-20b") is True
    assert unset["reasoning_effort"] == "low"
    assert optimise.default_reasoning({}, "llama-3.3-70b-versatile") is False


def test_the_cache_key_separates_applications_modes_documents_and_parameters() -> None:
    app = uuid.uuid4()
    payload = {"model": "m", "messages": [LATEST], "temperature": 0}

    def key(**overrides: Any) -> str:
        args: dict[str, Any] = {
            "application_id": app,
            "is_test": False,
            "model": "m",
            "payload": payload,
            "documents": "",
        }
        return optimise.cache_key(**{**args, **overrides})

    base = key()
    assert key(application_id=uuid.uuid4()) != base
    assert key(is_test=True) != base
    assert key(documents="abc") != base
    assert key(payload={**payload, "temperature": 1}) != base
    assert key(payload={**payload, "messages": [SYSTEM, LATEST]}) != base
    # Fields that do not change the answer do not split the cache.
    assert key(payload={**payload, "user": "someone", "stream": False}) == base
    assert base.startswith(f"answer:{app}:")
