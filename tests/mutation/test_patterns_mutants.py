"""Tier-0 span finding: where a card sits inside a longer run of digits, the
checksums' own guards, ties between neighbouring matches, and the score and
specificity each kind carries."""

from __future__ import annotations

import pytest

from app.modules.detect import patterns
from app.modules.detect.base import Side, Span

CARD = "4111 1111 1111 1111"
# Luhn-valid at 19 digits, the longest a card number runs.
CARD_19 = "4111 1111 1111 1111 110"


@pytest.mark.parametrize(
    ("text", "span"),
    [
        # A stray digit before the card: the card starts after the separator.
        (f"7 {CARD}", (2, 21)),
        (f"pay 7 {CARD}", (6, 25)),
        # A trailing separator is left in the text.
        ("4111-1111-1111-1111-", (0, 19)),
        ("4111-1111-1111-1111-x", (0, 19)),
        # Two parts pass the checksum; the longer one is the card.
        ("8 0649 299 195 6809 0", (2, 21)),
        # The whole run fails the checksum, and its longest valid part is 19 digits.
        (f"{CARD_19} 5", (0, 23)),
    ],
)
def test_the_card_is_located_exactly_inside_a_longer_run(text: str, span: tuple[int, int]) -> None:
    assert patterns.find_spans(text) == [Span("pii.card_number", *span)]


def test_the_checksums_refuse_values_of_the_wrong_length_or_alphabet() -> None:
    # Each of these would pass its checksum arithmetic; only the guard refuses it.
    assert patterns._luhn("400000000002") is False  # Luhn-valid, but 12 digits
    assert patterns._luhn("4111 1111 1111 111x") is False
    assert patterns._verhoeff("10000000008") is False  # Verhoeff-valid, but 11 digits
    assert patterns._gstin_valid("27AAPFU0939F1Z") is False  # 14 characters
    assert patterns._gstin_valid("27aapfu0939f1zv") is False  # lower case is not GSTIN


def test_matches_that_only_touch_are_both_kept() -> None:
    touching = [Span("pii.pan", 0, 10), Span("pii.email", 10, 20), Span("pii.phone", 20, 30)]
    assert patterns._resolve(touching) == touching
    # The less specific match lies before the one kept first.
    before = [Span("pii.phone", 0, 10), Span("pii.pan", 10, 20)]
    assert patterns._resolve(before) == before


def test_ifsc_and_passport_are_named_as_themselves() -> None:
    kinds = [s.kind for s in patterns.find_spans("IFSC HDFC0001234 passport A1234567")]
    assert kinds == ["pii.ifsc", "pii.passport_in"]


@pytest.mark.parametrize(
    ("kind", "score"),
    [
        ("secret.aws_access_key", 1.0),
        ("pii.aadhaar", 0.95),
        ("pii.card_number", 0.9),
        ("pii.ifsc", 0.6),
        ("pii.email", 0.5),  # no score of its own
    ],
)
def test_each_kind_scores_as_listed(kind: str, score: float) -> None:
    assert patterns.score(kind) == score


@pytest.mark.parametrize(
    ("span", "rank"),
    [
        (Span("secret.github_token", 5, 9), (9, 4)),
        (Span("pii.pan", 5, 15), (4, 10)),
        (Span("pii.name", 5, 8), (2, 3)),  # no priority of its own
    ],
)
def test_specificity_is_priority_then_length(span: Span, rank: tuple[int, int]) -> None:
    assert patterns.specificity(span) == rank


def test_a_scan_reports_each_kind_with_its_score_and_count() -> None:
    signals = patterns.Patterns().scan(f"{CARD} and {CARD}", Side.PROMPT)
    assert [(s.kind, s.score, s.count) for s in signals] == [("pii.card_number", 0.9, 2)]
