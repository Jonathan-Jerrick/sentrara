"""The demo seed's traffic holds to what the real gateway would record."""

from __future__ import annotations

import random
import uuid
from datetime import UTC, datetime
from decimal import Decimal
from statistics import mean
from types import SimpleNamespace
from typing import Any

import pytest

from app import seed_traffic


@pytest.fixture(scope="module")
def payloads() -> list[dict[str, Any]]:
    support, demo = uuid.uuid4(), uuid.uuid4()
    customers = {f"cust-{2000 + n}": (uuid.uuid4(), support) for n in range(50)}
    customers |= {f"demo-{3000 + n}": (uuid.uuid4(), demo) for n in range(10)}
    policies: dict[str, Any] = {
        name: SimpleNamespace(id=uuid.uuid4(), name=name, enforced_version=1)
        for name in ("indian-id-protection", "abusive-language", "stop-prompt-injection")
    }
    return seed_traffic.calls(
        random.Random(1), datetime.now(UTC), uuid.uuid4(), customers, policies
    )


def test_a_call_the_provider_never_answered_has_no_tokens_and_no_cost(
    payloads: list[dict[str, Any]],
) -> None:
    unanswered = [p for p in payloads if p["status"] in ("blocked", "refused", "error")]
    assert {p["status"] for p in unanswered} == {"blocked", "refused", "error"}
    for p in unanswered:
        assert p["tokens_in"] == p["tokens_out"] == 0
        assert Decimal(p["cost_usd"]) == 0
        assert p["usage_by_reason"] == {}


def test_an_answered_call_has_tokens_unless_it_came_from_the_cache(
    payloads: list[dict[str, Any]],
) -> None:
    for p in payloads:
        if p["status"] != "ok":
            continue
        if p["cache_hit"]:
            assert p["tokens_in"] == 0
            assert Decimal(p["cost_usd"]) == 0
        else:
            assert p["tokens_in"] > 0
            assert p["tokens_out"] > 0
            assert Decimal(p["cost_usd"]) > 0
            reasons = p["usage_by_reason"]
            assert (
                sum(v for k, v in reasons.items() if k not in ("output", "reasoning"))
                == (p["tokens_in"])
            )


def test_usage_by_reason_looks_like_a_chat_app_not_four_quarters(
    payloads: list[dict[str, Any]],
) -> None:
    answered = [p["usage_by_reason"] for p in payloads if p["usage_by_reason"]]
    totals = {k: sum(r[k] for r in answered) for k in ("system", "history", "latest", "documents")}
    whole = sum(totals.values())
    shares = sorted(v / whole for v in totals.values())
    # Not near-equal quarters: the largest share is at least twice the smallest.
    assert shares[-1] >= 2 * shares[0], shares
    # The system prompt is the same size every time; documents come on some calls only.
    assert {r["system"] for r in answered} <= {148, 152, 161}
    assert 0.15 < mean(1 if r["documents"] else 0 for r in answered) < 0.35
