"""Tier 0: things with a shape, found by looking for that shape.

Credentials and structured identifiers are the case where a regex genuinely
beats a model. An AWS key id is sixteen characters after a fixed prefix; a PAN
is five letters, four digits, a letter. There is nothing to infer. A classifier
would be slower, larger, and wrong more often.

Where a format carries a checksum, it is verified. Card numbers, Aadhaar and
GSTIN all look like plenty of things that are not card numbers, Aadhaar numbers
or GSTINs — an order id, a serial number, a timestamp with the separators
stripped. Checking the digit is the difference between a detector people keep on
and one they switch off in a fortnight.

Precision matters more than recall here. A signal that fires on ordinary traffic
gets disabled, and after that it measures nothing at all.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable

from app.modules.detect.base import ScanContext, Side, Signal, Span

VERSION = "1"


# --- credentials -----------------------------------------------------------
# These carry full weight downstream. Once a live key has been forwarded to a
# third party and written into their logs, there is no taking it back.
_SECRETS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("groq_key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_key", re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{20,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
)

# --- personal data ---------------------------------------------------------
_PII: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]{2,}\b")),
    (
        "phone",
        re.compile(
            r"(?<![\d.])(?:"
            r"(?:\+\d{1,3}[ -]?)?(?:\(\d{2,4}\)|\d{2,4})[ -]\d{3,4}[ -]?\d{3,4}"
            # Indian mobiles, written the way people write them: 98765 43210.
            r"|(?:\+91[ -]?)?[6-9]\d{4}[ -]?\d{5}"
            r")(?!\d)"
        ),
    ),
    ("ip_address", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
)

# --- India ------------------------------------------------------------------
# The identifiers a service operating here actually has to care about, and the
# ones a model trained on English-language web text will never recognise.
_PAN = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_GSTIN = re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][0-9A-Z]Z[0-9A-Z]\b")
_IFSC = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
_AADHAAR = re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)")
_PASSPORT_IN = re.compile(r"\b[A-PR-WY][1-9]\d\s?\d{4}[1-9]\b")

_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def _luhn(digits: str) -> bool:
    """Card-shaped numbers that fail this are usually order ids."""
    stripped = re.sub(r"[ -]", "", digits)
    if len(stripped) < 13 or not stripped.isdigit():
        return False
    total, alternate = 0, False
    for char in reversed(stripped):
        value = int(char)
        if alternate:
            value *= 2
            if value > 9:
                value -= 9
        total += value
        alternate = not alternate
    return total % 10 == 0


# Verhoeff, which is what Aadhaar uses. Not Luhn — it catches transpositions
# that Luhn misses, which is why UIDAI chose it, and a Luhn check here would
# accept numbers Aadhaar itself rejects.
_D = (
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
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _verhoeff(number: str) -> bool:
    digits = re.sub(r"[ -]", "", number)
    if len(digits) != 12 or not digits.isdigit():
        return False
    check = 0
    for position, digit in enumerate(reversed(digits)):
        check = _D[check][_P[position % 8][int(digit)]]
    return check == 0


def _gstin_valid(value: str) -> bool:
    """The 15th character is a checksum over the first fourteen."""
    alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if len(value) != 15:
        return False
    total = 0
    for index, char in enumerate(value[:14]):
        if char not in alphabet:
            return False
        product = alphabet.index(char) * (2 if index % 2 else 1)
        total += product // 36 + product % 36
    return alphabet[(36 - total % 36) % 36] == value[14]


def _card_in(run: str) -> tuple[int, int] | None:
    """Where in a run of digits the card is. A run that fails as a whole (a
    count or an expiry written after the card) has its parts between separators
    tried, longest first; unseparated digits are never split, which is how order
    ids look."""
    if _luhn(run):
        return 0, len(run)
    starts = [0, *(i + 1 for i, c in enumerate(run) if c in " -")]
    ends = [*(i for i, c in enumerate(run) if c in " -"), len(run)]
    for start, end in sorted(
        ((a, b) for a in starts for b in ends if b > a), key=lambda part: part[0] - part[1]
    ):
        piece = run[start:end]
        if 13 <= sum(c.isdigit() for c in piece) <= 19 and _luhn(piece):
            return start, end
    return None


def _cards(text: str) -> list[Span]:
    spans = []
    for m in _CARD.finditer(text):
        # The pattern can end on a separator; leave it in the text.
        found = _card_in(m.group().rstrip(" -"))
        if found is not None:
            spans.append(Span("pii.card_number", m.start() + found[0], m.start() + found[1]))
    return spans


_CHECKED: tuple[tuple[str, re.Pattern[str], Callable[[str], bool]], ...] = (
    # Checksummed, so a match is a real identifier rather than a coincidence of shape.
    ("pii.aadhaar", _AADHAAR, _verhoeff),
    ("pii.gstin", _GSTIN, _gstin_valid),
)

_SCORES: dict[str, float] = {
    "pii.card_number": 0.9,
    "pii.aadhaar": 0.95,
    "pii.gstin": 0.8,
    "pii.pan": 0.8,
    "pii.ifsc": 0.6,
    "pii.passport_in": 0.7,
}


# When matches of different kinds cover the same characters, the more specific
# claim wins: a number that passes the Aadhaar checksum is an Aadhaar, not also
# a phone number, so one value is one finding.
_PRIORITY: dict[str, int] = {
    "pii.card_number": 5,
    "pii.aadhaar": 5,
    "pii.gstin": 5,
    "pii.pan": 4,
    "pii.ifsc": 4,
    "pii.passport_in": 4,
    "pii.email": 3,
    "pii.iban": 3,
    "pii.phone": 1,
    "pii.ip_address": 1,
}


def specificity(span: Span) -> tuple[int, int]:
    priority = 9 if span.kind.startswith("secret.") else _PRIORITY.get(span.kind, 2)
    return (priority, span.end - span.start)


def _resolve(spans: list[Span]) -> list[Span]:
    kept: list[Span] = []
    for span in sorted(spans, key=specificity, reverse=True):
        if all(span.end <= other.start or span.start >= other.end for other in kept):
            kept.append(span)
    return sorted(kept, key=lambda s: s.start)


def find_spans(text: str) -> list[Span]:
    """Every match, by kind, with overlaps settled in favour of the most specific."""
    if not text:
        return []
    spans: list[Span] = []
    for kind, pattern in _SECRETS:
        spans.extend(Span(f"secret.{kind}", m.start(), m.end()) for m in pattern.finditer(text))
    for kind, pattern in _PII:
        spans.extend(Span(f"pii.{kind}", m.start(), m.end()) for m in pattern.finditer(text))
    spans.extend(_cards(text))
    for kind, pattern, valid in _CHECKED:
        spans.extend(
            Span(kind, m.start(), m.end()) for m in pattern.finditer(text) if valid(m.group())
        )
    for kind, pattern in (("pan", _PAN), ("ifsc", _IFSC), ("passport_in", _PASSPORT_IN)):
        spans.extend(Span(f"pii.{kind}", m.start(), m.end()) for m in pattern.finditer(text))
    return _resolve(spans)


def score(kind: str) -> float:
    if kind.startswith("secret."):
        return 1.0
    return _SCORES.get(kind, 0.5)


class Patterns:
    """Credentials, structured PII, and Indian identifiers."""

    name = "patterns"
    version = VERSION
    tier = 0

    def available(self) -> bool:
        return True

    def scan(self, text: str, where: Side, context: ScanContext | None = None) -> list[Signal]:
        counts = Counter(span.kind for span in find_spans(text))
        return [Signal(kind, score=score(kind), count=n) for kind, n in counts.items()]
