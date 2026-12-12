"""The JSON helper writes what orjson wrote, byte for byte where it matters, and
refuses what orjson refused. The expected bytes were taken from orjson 3.11.6."""

from __future__ import annotations

import enum
import uuid
from datetime import UTC, date, datetime, timedelta, timezone

import pytest

from app.core import jsonio


class Side(enum.StrEnum):
    PROMPT = "prompt"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"a": 1, "b": [1, 2, {"c": None}], "d": "x"}, b'{"a":1,"b":[1,2,{"c":null}],"d":"x"}'),
        ('हिन्दी ₹   "q" \\ \n\t', '"हिन्दी ₹   \\"q\\" \\\\ \\n\\t"'.encode()),
        ("\x00\x1f\x7f😀", b'"\\u0000\\u001f\x7f\xf0\x9f\x98\x80"'),
        (0.1, b"0.1"),
        (-0.0, b"-0.0"),
        (123456789012345678, b"123456789012345678"),
        (
            datetime(2026, 12, 12, 10, 0, 0, 123456, tzinfo=UTC),
            b'"2026-12-12T10:00:00.123456+00:00"',
        ),
        (
            datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=5, minutes=30))),
            b'"2026-01-01T00:00:00+05:30"',
        ),
        (date(2026, 12, 12), b'"2026-12-12"'),
        (uuid.UUID(int=12345), b'"00000000-0000-0000-0000-000000003039"'),
        ({Side.PROMPT: Side.PROMPT}, b'{"prompt":"prompt"}'),
        ([True, False, None, [], {}], b"[true,false,null,[],{}]"),
    ],
)
def test_compact_output_matches_orjson(value: object, expected: bytes) -> None:
    assert jsonio.dumps(value) == expected


def test_sorted_and_indented_output_match_orjson() -> None:
    value = {"z": 1, "a": {"y": [1, 2], "b": 3}}
    assert jsonio.dumps(value, sort_keys=True) == b'{"a":{"b":3,"y":[1,2]},"z":1}'
    assert jsonio.dumps(value, indent=True) == (
        b'{\n  "z": 1,\n  "a": {\n    "y": [\n      1,\n      2\n    ],\n    "b": 3\n  }\n}'
    )


def test_not_a_number_is_never_written() -> None:
    with pytest.raises(ValueError, match="not JSON compliant"):
        jsonio.dumps({"x": float("nan")})


def test_an_unknown_type_is_refused() -> None:
    with pytest.raises(TypeError):
        jsonio.dumps(object())


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a":NaN}',
        b"1e999",
        b'["\\ud800"]',
        b'{"\\udfff":1}',
        '{"a":1}'.encode("utf-16"),
        b"Infinity",
        b"-Infinity",
        b"\xff",
        b"[" * 100_000,
        b'{"a":1}x',
        b"",
    ],
)
def test_malformed_input_is_a_decode_error(raw: bytes) -> None:
    with pytest.raises(jsonio.JSONDecodeError):
        jsonio.loads(raw)


def test_round_trip() -> None:
    value = {"prompt": "₹500 कब", "n": [1, 2.5, None], "ok": True}
    assert jsonio.loads(jsonio.dumps(value)) == value


def test_a_surrogate_pair_and_large_finite_numbers_still_decode() -> None:
    assert jsonio.loads(b'["\\ud83d\\ude00", 1e308]') == ["\U0001f600", 1e308]


def test_a_lone_surrogate_in_text_and_an_oversized_integer_are_decode_errors() -> None:
    with pytest.raises(jsonio.JSONDecodeError):
        jsonio.loads('["\ud800"]')
    with pytest.raises(jsonio.JSONDecodeError):
        jsonio.loads(b"1" * 5000)
