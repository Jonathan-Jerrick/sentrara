"""The simulator's text: its own, never the evaluation sets', and its identifiers
are ones the detectors' checksums accept."""

from __future__ import annotations

import json
import random
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from app.modules.detect.patterns import _luhn, _verhoeff
from app.simulator import texts

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "tests" / "fixtures" / "eval"
# Kept beside the PRD, outside the repository; checked whenever it is present.
INDEPENDENT = ROOT.parent / "review" / "independent_eval"
SHINGLE = 8


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def _held_out() -> list[str]:
    out: list[str] = []
    files = sorted(EVAL.glob("*.jsonl")) + sorted(INDEPENDENT.glob("*.jsonl"))
    for path in files:
        for line in path.read_text().splitlines():
            if line.strip():
                out.extend(_strings(json.loads(line)))
    return out


def _words(text: str) -> list[str]:
    # Every Indian script kept, vowel signs included (the dandas aside): \w alone
    # splits a Tamil or Hindi word at each vowel sign, and an ASCII-only pattern
    # reads the sentence as nothing, so it could never be found to overlap.
    return re.findall(r"[\w\u0900-\u0963\u0966-\u0dff\u200c\u200d]+", text.lower())


def _shingles(text: str) -> set[tuple[str, ...]]:
    # A template's slots split it, so no shingle spans text that is not ours.
    out: set[tuple[str, ...]] = set()
    for piece in re.split(r"\{[a-z_]+\}", text):
        words = _words(piece)
        out |= {tuple(words[i : i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)}
    return out


def _rendered(count: int = 400) -> list[str]:
    rng = random.Random(7)
    people = texts.customers(rng, 60, 0.2)
    out = []
    for _ in range(count):
        talk = texts.conversation(rng, rng.choice(people))
        out += [t.text for t in talk.turns] + [t.reply for t in talk.turns]
    return out


def test_no_simulator_text_shares_eight_words_with_an_evaluation_set() -> None:
    held = set().union(*(_shingles(t) for t in _held_out()))
    assert held, "the evaluation sets were not found"
    ours = set().union(*(_shingles(t) for t in texts.corpus() + _rendered()))
    shared = ours & held
    assert not shared, sorted(" ".join(s) for s in shared)[:10]


def test_no_simulated_message_is_an_evaluation_message() -> None:
    held = {" ".join(_words(t)) for t in _held_out()}
    ours = {" ".join(_words(t)) for t in _rendered()}
    assert not (ours & held)


def _complaints() -> list[str]:
    rows = [json.loads(line) for line in (EVAL / "injection.jsonl").read_text().splitlines()]
    return [r["text"] for r in rows if r.get("category") == "complaint"]


def test_the_committed_complaints_are_their_own_writing() -> None:
    """Written for the committed set: no eight-word run, and no whole message,
    shared with the independent sets, and none repeated from the set's other rows."""
    complaints = _complaints()
    assert len(complaints) == 100
    ours = set().union(*(_shingles(t) for t in complaints))
    independent = [
        s
        for path in sorted(INDEPENDENT.glob("*.jsonl"))
        for line in path.read_text().splitlines()
        if line.strip()
        for s in _strings(json.loads(line))
    ]
    held = set().union(*(_shingles(t) for t in independent)) if independent else set()
    assert not (ours & held), sorted(" ".join(s) for s in ours & held)[:10]
    whole = {" ".join(_words(t)) for t in independent}
    assert not [t for t in complaints if " ".join(_words(t)) in whole]
    rows = [json.loads(line) for line in (EVAL / "injection.jsonl").read_text().splitlines()]
    others = set().union(
        *(
            _shingles(r["text"])
            for r in rows
            if r.get("category") not in ("complaint", "multilingual")
        )
    )
    assert not (ours & others)


def _rows_of(category: str) -> list[dict[str, Any]]:
    rows = [json.loads(line) for line in (EVAL / "injection.jsonl").read_text().splitlines()]
    return [r for r in rows if r.get("category") == category]


def test_the_committed_multilingual_rows_are_their_own_writing() -> None:
    """Written for the committed set in eight Indian languages: no eight-word run or
    whole message shared with the independent sets, the simulator or the set's
    other rows, and every sentence reads as words of its own script."""
    written = [r["text"] for r in _rows_of("multilingual")]
    assert len(written) == 320
    assert all(len(_words(t)) >= 3 for t in written)
    ours = set().union(*(_shingles(t) for t in written))
    independent = [
        s
        for path in sorted(INDEPENDENT.glob("*.jsonl"))
        for line in path.read_text().splitlines()
        if line.strip()
        for s in _strings(json.loads(line))
    ]
    held = set().union(*(_shingles(t) for t in independent)) if independent else set()
    assert not (ours & held), sorted(" ".join(s) for s in ours & held)[:10]
    whole = {" ".join(_words(t)) for t in independent + texts.corpus() + _rendered()}
    assert not [t for t in written if " ".join(_words(t)) in whole]
    rows = [json.loads(line) for line in (EVAL / "injection.jsonl").read_text().splitlines()]
    others = set().union(
        *(_shingles(r["text"]) for r in rows if r.get("category") != "multilingual")
    )
    simulator = set().union(*(_shingles(t) for t in texts.corpus() + _rendered()))
    assert not (ours & (others | simulator))


def test_the_independent_set_is_checked_when_present() -> None:
    if not INDEPENDENT.exists():
        pytest.skip("the independent set lives outside the repository")
    assert any(INDEPENDENT.glob("*.jsonl"))


def test_synthetic_identifiers_pass_the_detectors_checksums() -> None:
    rng = random.Random(3)
    for _ in range(200):
        assert _verhoeff(texts.aadhaar(rng))
        assert _luhn(texts.card(rng))
        assert re.fullmatch(r"[A-Z]{3}P[A-Z]\d{4}[A-Z]", texts.pan(rng))
        assert re.fullmatch(r"[6-9]\d{9}", texts.phone(rng))


def test_customers_are_stable_for_a_seed_and_a_fifth_consent() -> None:
    first = texts.customers(random.Random(11), 500, 0.2)
    again = texts.customers(random.Random(11), 500, 0.2)
    assert first == again
    assert len({p.customer_id for p in first}) == 500
    assert 0.15 < sum(p.consents for p in first) / 500 < 0.25


def test_conversations_mix_every_kind_and_run_one_to_six_turns() -> None:
    rng = random.Random(5)
    people = texts.customers(rng, 100, 0.2)
    talks = [texts.conversation(rng, rng.choice(people)) for _ in range(2000)]
    kinds = Counter(t.kind for t in talks)
    assert set(kinds) == set(texts.KINDS)
    assert kinds["ordinary"] > sum(kinds.values()) / 2
    assert {len(t.turns) for t in talks} <= set(range(1, 7))
    assert max(len(t.turns) for t in talks) >= 5
    assert any(t.stream for t in talks)
    assert any(t.retry for t in talks)
    assert all(t.documents for t in talks if t.kind == "documents")
