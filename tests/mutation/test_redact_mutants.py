"""Replacing spans: empty and touching spans, a more specific match taking over
a merged region, and the placeholder for a kind with no label of its own."""

from __future__ import annotations

import pytest

from app.modules.detect.base import Span
from app.modules.detect.redact import apply, placeholder


def test_an_empty_span_replaces_nothing() -> None:
    assert apply("abc", [Span("pii.email", 1, 1)]) == ("abc", 0)


def test_touching_spans_are_replaced_separately() -> None:
    spans = [Span("pii.email", 0, 3), Span("pii.phone", 3, 6)]
    assert apply("abcdef", spans) == ("[EMAIL][PHONE]", 2)


def test_a_more_specific_overlap_names_the_whole_region() -> None:
    spans = [Span("pii.phone", 0, 8), Span("secret.aws_access_key", 2, 6)]
    assert apply("0123456789", spans) == ("[SECRET]89", 1)


def test_spans_after_a_merged_region_are_still_replaced() -> None:
    spans = [Span("pii.phone", 0, 4), Span("pii.phone", 2, 6), Span("pii.email", 8, 10)]
    assert apply("0123456789", spans) == ("[PHONE]67[EMAIL]", 2)


@pytest.mark.parametrize(
    ("kind", "shown"),
    [
        ("pii.vehicle_number", "[VEHICLE_NUMBER]"),
        ("custom.team.employee_id", "[EMPLOYEE_ID]"),
    ],
)
def test_a_kind_without_a_label_is_named_by_its_last_part(kind: str, shown: str) -> None:
    assert placeholder(kind) == shown
