"""A customer's pending usage, reservations and request rate with Redis down:
each fails open with a warning, as the module promises, and never refuses or
crashes a call. Redis here is a client for a port nothing listens on."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Iterator
from datetime import UTC, date, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from redis.asyncio import Redis

from app.db import redis as redis_module
from app.db.models import Policy
from app.db.redis import Purpose
from app.modules.customers import history
from app.modules.customers import service as customers


@pytest.fixture
def redis_down() -> Iterator[None]:
    saved = dict(redis_module._clients)
    for purpose in Purpose:
        redis_module._clients[purpose] = Redis.from_url(
            "redis://127.0.0.1:1/0", socket_connect_timeout=0.2, socket_timeout=0.2
        )
    yield
    redis_module._clients.clear()
    redis_module._clients.update(saved)


def payload(**values: Any) -> dict[str, Any]:
    return {
        "call_id": str(uuid.uuid4()),
        "end_user_id": str(uuid.uuid4()),
        "created_at": datetime.now(UTC).isoformat(),
        "status": "ok",
        "tokens_in": 5,
        "tokens_out": 9,
        **values,
    }


def warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]


async def test_holding_and_releasing_usage_fails_open(
    redis_down: None, caplog: pytest.LogCaptureFixture
) -> None:
    reservation = customers.Reservation(key="k", member="m", cap=10, lowered=False)
    with caplog.at_level(logging.WARNING):
        await customers.hold(payload(), reservation)
        await customers.release([payload()])
        await customers.release_reservation(reservation)
    # Not settled: the reservation still expires on its own.
    assert reservation.settled is False
    assert warnings(caplog) == [
        "pending usage unavailable; allowance trails the worker",
        "could not release pending usage; it ages out on its own",
        "could not release a reservation; it expires on its own",
    ]


async def test_pending_usage_reads_as_none_while_redis_is_down(redis_down: None) -> None:
    assert await customers.pending(uuid.uuid4(), date(2026, 12, 1), is_test=False) == 0


async def test_the_customer_rate_limit_lets_calls_through_while_redis_is_down(
    redis_down: None, caplog: pytest.LogCaptureFixture
) -> None:
    application = SimpleNamespace(id=uuid.uuid4(), customer_rpm_limit=1)
    with caplog.at_level(logging.WARNING):
        await customers.check_rate(application, "cust_1")  # type: ignore[arg-type]
        await customers.check_rate(application, "cust_1")  # type: ignore[arg-type]
    assert warnings(caplog) == ["customer rate limiter unavailable, request allowed through"] * 2


async def test_nothing_to_hold_or_release_touches_redis(redis_down: None) -> None:
    """A refused call, or one with no customer, holds nothing; so nothing fails."""
    await customers.hold(payload(status="refused"))
    await customers.hold(payload(end_user_id=None))
    await customers.release([payload(status="blocked"), {"call_id": "x"}])
    await customers.release_reservation(None)
    settled = customers.Reservation(key="k", member="m", cap=1, lowered=False, settled=True)
    await customers.release_reservation(settled)


# --------------------------------------------------------------------------
# counted decisions for history rules
# --------------------------------------------------------------------------

SUSPEND_ON_HISTORY = {
    "rules": [
        {
            "id": "three-strikes",
            "action": "suspend",
            "when": {"type": "history", "outcome": "blocked", "at_least": 3, "within_hours": 24},
        }
    ]
}


def counting_policy() -> Policy:
    return Policy(
        id=uuid.uuid4(),
        name="strikes",
        mode="enforce",
        version=1,
        enforced_version=1,
        definition=SUSPEND_ON_HISTORY,
        enforced_definition=SUSPEND_ON_HISTORY,
    )


async def test_a_decision_redis_did_not_take_is_left_to_the_ledger(
    redis_down: None, caplog: pytest.LogCaptureFixture
) -> None:
    policy = counting_policy()
    blocked = payload(status="blocked", outcome="blocked", signals={"deciders": [str(policy.id)]})
    history._gaps.missed = False
    with caplog.at_level(logging.WARNING):
        await history.note(blocked, [policy])
    assert history._gaps.missed is True
    assert warnings(caplog) == ["could not note a counted decision; the ledger covers it"]
    history._gaps.missed = False


async def test_decisions_that_are_not_counted_are_never_noted(redis_down: None) -> None:
    """Nothing here reaches Redis, which is down: each returns before trying."""
    policy = counting_policy()
    deciders = {"deciders": [str(policy.id)]}
    for skipped in (
        payload(outcome="allowed", signals=deciders),
        payload(outcome="blocked", end_user_id=None, signals=deciders),
        payload(outcome="blocked", signals={**deciders, "advisory_only": True}),
        payload(outcome="blocked", signals={"deciders": [str(uuid.uuid4())]}),
        payload(outcome="flagged", signals=deciders),
    ):
        await history.note(skipped, [policy])
    assert history._gaps.missed is False


async def test_forgetting_or_restarting_a_count_with_redis_down_is_only_logged(
    redis_down: None, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING):
        await history.forget(uuid.uuid4(), {str(uuid.uuid4())}, uuid.uuid4())
        await history.restart(uuid.uuid4(), str(uuid.uuid4()), datetime.now(UTC))
    assert warnings(caplog) == [
        "could not drop an overturned decision from the count",
        "could not trim a restarted count",
    ]
