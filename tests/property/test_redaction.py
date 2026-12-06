"""Redaction: nothing the tier-0 detectors find survives it, on any text.

The identifiers planted below carry valid checksums computed here from the
published algorithms, not borrowed from `patterns.py`, so a mistake there
cannot make both sides of the assertion agree.
"""

from __future__ import annotations

import re

from hypothesis import given
from hypothesis import strategies as st

from app.modules.detect.base import Span
from app.modules.detect.patterns import find_spans
from app.modules.detect.redact import apply, disjoint

DIGITS = "0123456789"
ALNUM36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Characters that break text handling: combining marks, bidi controls,
# zero-width characters, non-ASCII digits (which `\d` matches), full-width
# forms, and the punctuation the patterns are built on.
TRICKY = (
    "́",  # combining acute
    "̸",  # combining long solidus overlay
    "\u202e",  # right-to-left override
    "\u200f",  # right-to-left mark
    "\u2067",  # right-to-left isolate
    "\u200b",  # zero-width space
    "‍",  # zero-width joiner
    "﻿",  # byte order mark
    "٣",  # Arabic-Indic digit three
    "४",  # Devanagari digit four
    "４",  # full-width digit four
    "א",  # Hebrew alef
    "ا",  # Arabic alef
    *"@.-+ \n",
)

# `st.characters` leaves out surrogates, which valid JSON text cannot carry.
unicode_text = st.text(
    st.one_of(st.characters(), st.sampled_from(TRICKY), st.sampled_from(DIGITS)), max_size=200
)

# Verhoeff as published (dihedral group D5): multiplication, permutation, inverse.
_VD = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VP = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_VINV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_digit(payload: str) -> str:
    check = 0
    for position, char in enumerate(reversed(payload)):
        check = _VD[check][_VP[(position + 1) % 8][int(char)]]
    return str(_VINV[check])


def luhn_digit(payload: str) -> str:
    total = 0
    for position, char in enumerate(reversed(payload)):
        value = int(char) * (2 if position % 2 == 0 else 1)
        total += value - 9 if value > 9 else value
    return str((10 - total % 10) % 10)


def gstin_digit(first14: str) -> str:
    total = 0
    for index, char in enumerate(first14):
        product = ALNUM36.index(char) * (2 if index % 2 else 1)
        total += product // 36 + product % 36
    return ALNUM36[(36 - total % 36) % 36]


def grouped(digits: str, separator: str) -> str:
    return separator.join(digits[i : i + 4] for i in range(0, len(digits), 4))


@st.composite
def aadhaars(draw: st.DrawFn) -> str:
    payload = draw(st.sampled_from("23456789")) + draw(st.text(DIGITS, min_size=10, max_size=10))
    return grouped(payload + verhoeff_digit(payload), draw(st.sampled_from(("", " ", "-"))))


@st.composite
def cards(draw: st.DrawFn) -> str:
    length = draw(st.integers(min_value=13, max_value=19))
    payload = draw(st.sampled_from("3456")) + draw(
        st.text(DIGITS, min_size=length - 2, max_size=length - 2)
    )
    return grouped(payload + luhn_digit(payload), draw(st.sampled_from(("", " ", "-"))))


pans = st.from_regex(r"[A-Z]{5}[0-9]{4}[A-Z]", fullmatch=True)


@st.composite
def gstins(draw: st.DrawFn) -> str:
    state = draw(st.text(DIGITS, min_size=2, max_size=2))
    first14 = state + draw(pans) + draw(st.sampled_from(ALNUM36[1:])) + "Z"
    return first14 + gstin_digit(first14)


credentials = st.one_of(
    st.from_regex(r"AKIA[0-9A-Z]{16}", fullmatch=True),
    st.from_regex(r"ghp_[A-Za-z0-9]{36}", fullmatch=True),
    st.from_regex(r"gsk_[A-Za-z0-9]{52}", fullmatch=True),
    st.from_regex(r"sk_live_[0-9A-Za-z]{24}", fullmatch=True),
    st.from_regex(r"sk-[A-Za-z0-9_-]{30}[A-Za-z0-9]", fullmatch=True),
)

identifiers = st.one_of(
    aadhaars(),
    cards(),
    pans,
    gstins(),
    st.from_regex(r"[A-Z]{4}0[A-Z0-9]{6}", fullmatch=True),  # IFSC
    st.from_regex(r"[a-z][a-z0-9._+-]{0,15}@[a-z0-9]{1,10}\.(com|in|org|co\.in)", fullmatch=True),
    st.from_regex(r"(\+91 )?[6-9][0-9]{4} [0-9]{5}", fullmatch=True),  # Indian mobile
    credentials,
)

# Each contains a character no pattern spans (`;`, `|`, `(`, `)`, `,`), so a
# planted value cannot merge with the random text beside it. Plain spaces are
# tested separately below, where they do merge.
SEPARATORS = ("; ", " | ", " (", ") ", ", ")


def covered(spans: list[Span]) -> set[int]:
    return {i for span in disjoint(spans) for i in range(span.start, span.end)}


def kinds(spans: list[Span]) -> set[str]:
    return {span.kind for span in spans}


@given(unicode_text)
def test_redaction_never_raises_and_leaves_no_redacted_kind(text: str) -> None:
    spans = find_spans(text)
    out, count = apply(text, spans)
    assert count == len(disjoint(spans))
    assert not kinds(find_spans(out)) & kinds(spans)


@given(
    st.lists(
        st.tuples(
            unicode_text, st.sampled_from(SEPARATORS), identifiers, st.sampled_from(SEPARATORS)
        ),
        min_size=1,
        max_size=4,
    ),
    unicode_text,
)
def test_planted_identifiers_are_redacted_whole(
    pieces: list[tuple[str, str, str, str]], tail: str
) -> None:
    text, planted = "", []
    for filler, left, value, right in pieces:
        text += filler + left
        planted.append((value, len(text), len(text) + len(value)))
        text += value + right
    text += tail

    spans = find_spans(text)
    out, _ = apply(text, spans)
    hidden = covered(spans)
    for value, start, end in planted:
        assert set(range(start, end)) <= hidden, f"{value!r} not fully redacted"
        assert value not in out
    assert not kinds(find_spans(out)) & kinds(spans)


@given(
    cards(),
    st.from_regex(r"[0-9]{1,4}(/[0-9]{2})?", fullmatch=True),
)
def test_a_card_written_next_to_other_numbers_is_still_redacted(card: str, after: str) -> None:
    # "card 4111 1111 1111 1111 12/27": an expiry or a count after the number.
    text = f"card {card} {after} thanks"
    start = len("card ")
    assert set(range(start, start + len(card))) <= covered(find_spans(text))
    assert re.sub(r"[ -]", "", card) not in re.sub(r"[ -]", "", apply(text, find_spans(text))[0])
