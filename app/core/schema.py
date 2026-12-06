"""Request schemas that state what validation enforces, so the OpenAPI document,
and a fuzzer reading it, knows the real limits."""

from __future__ import annotations

from collections.abc import Iterable
from decimal import Decimal
from typing import Any

from pydantic import WithJsonSchema


def number(
    minimum: Decimal | int, maximum: Decimal | int, *, exclusive_minimum: bool = False
) -> WithJsonSchema:
    """A Decimal field as a bounded number. Pydantic otherwise also advertises an
    unbounded numeric string, which the bounds below still refuse."""
    low = "exclusiveMinimum" if exclusive_minimum else "minimum"
    return WithJsonSchema({"type": "number", low: float(minimum), "maximum": float(maximum)})


def one_of(values: Iterable[str]) -> dict[str, Any]:
    """The values a validator accepts, named in the schema as an enum."""
    return {"enum": sorted(values)}
