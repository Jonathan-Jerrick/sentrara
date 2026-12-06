"""Replacing matched spans with typed placeholders.

The placeholder names the kind of thing removed and nothing about it, so the
model still knows a card number was there and can answer around it.
"""

from __future__ import annotations

from app.modules.detect.base import Span
from app.modules.detect.patterns import specificity

_LABELS: dict[str, str] = {
    "pii.aadhaar": "AADHAAR",
    "pii.pan": "PAN",
    "pii.card_number": "CARD",
    "pii.email": "EMAIL",
    "pii.phone": "PHONE",
    "pii.gstin": "GSTIN",
    "pii.ifsc": "IFSC",
    "pii.passport_in": "PASSPORT",
    "pii.iban": "IBAN",
    "pii.ip_address": "IP_ADDRESS",
    "pii.name": "NAME",
    "pii.address": "ADDRESS",
    "pii.dob": "DOB",
}


def placeholder(kind: str) -> str:
    if kind.startswith("secret."):
        return "[SECRET]"
    return f"[{_LABELS.get(kind, kind.rsplit('.', maxsplit=1)[-1].upper())}]"


def disjoint(spans: list[Span]) -> list[Span]:
    """Overlapping spans merge into one region, named after the most specific.

    `find_spans` already settles overlaps between its own kinds; this covers
    spans gathered from several rules, so nothing of either is left in place.
    """
    merged: list[tuple[Span, int, int]] = []
    for span in sorted(spans, key=lambda s: (s.start, -(s.end - s.start))):
        if merged and span.start < merged[-1][2]:
            longest, start, end = merged[-1]
            if specificity(span) > specificity(longest):
                longest = span
            merged[-1] = (longest, start, max(end, span.end))
            continue
        merged.append((span, span.start, span.end))
    return [Span(longest.kind, start, end) for longest, start, end in merged]


def apply(text: str, spans: list[Span]) -> tuple[str, int]:
    """The text with each span replaced, and how many were replaced."""
    picked = disjoint([s for s in spans if 0 <= s.start < s.end <= len(text)])
    out: list[str] = []
    cursor = 0
    for span in picked:
        out.append(text[cursor : span.start])
        out.append(placeholder(span.kind))
        cursor = span.end
    out.append(text[cursor:])
    return "".join(out), len(picked)
