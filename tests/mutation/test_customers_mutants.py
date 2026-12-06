"""The allowance reservation's edges: which records count and how many tokens,
test and live kept apart, the right month's written usage, a one-token call
held and released, and what a refusal tells the customer.

The Redis tests run the real code against a real Redis, as the property test
does: a logical database nothing else uses and a fresh customer each time, so
they can run beside anything. Postgres reads are a stub keyed the way the real
rows are, so reading the wrong month or mode finds nothing."""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from datetime import UTC, date, datetime
from types import SimpleNamespace
from typing import Any, cast

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.errors import AllowanceExhausted
from app.db import redis as redis_module
from app.db.models import Application, EndUser
from app.modules.customers import service as customers

ID = uuid.UUID(int=9)
MONTH = date(2026, 9, 1)


@pytest.mark.parametrize(
    ("payload", "counts"),
    [
        ({"end_user_id": "u", "status": "ok"}, True),
        ({"end_user_id": "u"}, True),
        ({"status": "ok"}, False),
        ({"end_user_id": "u", "status": "blocked"}, False),
        ({"end_user_id": "u", "status": "refused"}, False),
    ],
)
def test_only_a_known_customers_forwarded_calls_count(
    payload: dict[str, Any], counts: bool
) -> None:
    assert customers._counts(payload) is counts


@pytest.mark.parametrize(
    ("payload", "tokens"),
    [
        ({"tokens_in": 3}, 3),
        ({"tokens_out": 4}, 4),
        ({"tokens_in": 3, "tokens_out": 4}, 7),
        ({"tokens_in": None, "tokens_out": None}, 0),
    ],
)
def test_a_records_tokens_are_what_went_in_and_out(payload: dict[str, Any], tokens: int) -> None:
    assert customers._tokens(payload) == tokens


def test_test_and_live_months_and_customers_each_have_their_own_keys() -> None:
    other = uuid.UUID(int=10)
    for key in (customers._pending_key, customers._reservation_key):
        keys = {key(ID, MONTH, True), key(ID, MONTH, False), key(ID, date(2026, 10, 1), True)}
        keys.add(key(other, MONTH, True))
        assert len(keys) == 4
    assert customers._pending_key(ID, MONTH, True) != customers._reservation_key(ID, MONTH, True)


@pytest.mark.parametrize(
    "created_at", ["2026-09-10T12:00:00+00:00", datetime(2026, 9, 10, tzinfo=UTC)]
)
def test_a_record_is_held_under_its_own_month_and_mode(created_at: str | datetime) -> None:
    payload = {"end_user_id": ID, "created_at": created_at, "is_test": True}
    assert customers._pending_key_of(payload) == customers._pending_key(ID, MONTH, True)


@pytest.mark.parametrize(("override", "allowance"), [(500, 500), (None, 1000), (0, None)])
def test_a_customer_override_replaces_the_default(
    override: int | None, allowance: int | None
) -> None:
    application = Application(default_monthly_allowance_tokens=1000)
    customer = EndUser(allowance_override=override)
    assert customers.base_allowance(application, customer) == allowance


def test_a_reset_already_past_is_retried_after_one_second() -> None:
    assert customers.seconds_until(date(2020, 1, 1)) == 1.0


async def test_releasing_no_reservation_is_a_no_op() -> None:
    await customers.release_reservation(None)


# --------------------------------------------------------------------------
# against Redis
# --------------------------------------------------------------------------

needs_redis = pytest.mark.skipif(not os.environ.get("REDIS_URL"), reason="needs REDIS_URL")


@pytest.fixture
def own_redis(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    # Outside the app's 0 to 4, so the integration suite's FLUSHDB never reaches it.
    monkeypatch.setenv("REDIS_DB_RATELIMIT", "15")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


class _Postgres:
    """Usage rows by (customer, month, is_test), as the table's primary key."""

    def __init__(self, rows: dict[tuple[uuid.UUID, date, bool], tuple[int, int]]) -> None:
        self.rows = rows

    async def get(self, model: Any, key: Any) -> Any:
        found = self.rows.get(key) if isinstance(key, tuple) else None
        return SimpleNamespace(tokens_in=found[0], tokens_out=found[1]) if found else None

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return SimpleNamespace(scalar_one=lambda: 0)


def customer() -> EndUser:
    return EndUser(id=uuid.uuid4(), organization_id=uuid.uuid4(), allowance_override=None)


def this_month() -> date:
    return customers.month_of(datetime.now(UTC))


def payload(who: EndUser, tokens: int, *, is_test: bool = False) -> dict[str, Any]:
    return {
        "call_id": str(uuid.uuid4()),
        "end_user_id": str(who.id),
        "created_at": datetime.now(UTC).isoformat(),
        "is_test": is_test,
        "status": "ok",
        "tokens_in": tokens,
        "tokens_out": 0,
    }


async def reserve(
    who: EndUser,
    db: _Postgres,
    *,
    is_test: bool = False,
    prompt: int = 200,
    cap: int = 100,
    limit: int = 1000,
) -> customers.Reservation | None:
    return await customers.reserve(
        cast(AsyncSession, db),
        Application(default_monthly_allowance_tokens=limit),
        who,
        is_test=is_test,
        call_id=uuid.uuid4(),
        prompt_tokens=prompt,
        answer_cap=cap,
        floor=10,
        ttl_s=60,
    )


async def stored(who: EndUser) -> int:
    client = redis_module.client(redis_module.Purpose.RATELIMIT)
    return int(await client.zcard(customers._pending_key(who.id, this_month(), False)))


@needs_redis
async def test_a_one_token_call_is_held_and_then_released(own_redis: None) -> None:
    who = customer()
    call = payload(who, 1)
    await customers.hold(call)
    assert await customers.pending(who.id, this_month(), is_test=False) == 1
    # A record the worker could not read does not stop the rest being released.
    await customers.release([{"end_user_id": str(who.id), "tokens_in": 5}, call])
    assert await customers.pending(who.id, this_month(), is_test=False) == 0
    # A call that used nothing is not held at all.
    await customers.hold(payload(who, 0))
    assert await stored(who) == 0


@needs_redis
async def test_test_calls_and_live_calls_draw_on_separate_allowances(own_redis: None) -> None:
    who = customer()
    await customers.hold(payload(who, 900, is_test=True))
    with pytest.raises(AllowanceExhausted):
        await reserve(who, _Postgres({}), is_test=True)
    live = await reserve(who, _Postgres({}), is_test=False)
    assert live is not None
    assert live.key == customers._reservation_key(who.id, this_month(), False)


@needs_redis
async def test_a_test_reservation_is_kept_under_the_test_key(own_redis: None) -> None:
    who = customer()
    reservation = await reserve(who, _Postgres({}), is_test=True)
    assert reservation is not None
    assert reservation.key == customers._reservation_key(who.id, this_month(), True)


@needs_redis
async def test_written_usage_of_this_month_and_mode_is_counted_in_full(own_redis: None) -> None:
    who = customer()
    db = _Postgres({(who.id, this_month(), False): (600, 300)})
    with pytest.raises(AllowanceExhausted) as refused:
        await reserve(who, db)
    resets = customers.next_month(this_month())
    assert refused.value.extra == {"resets_on": resets.isoformat()}
    assert refused.value.retry_after_s is not None
    assert abs(refused.value.retry_after_s - customers.seconds_until(resets)) < 60


@needs_redis
async def test_a_cap_is_lowered_only_when_it_does_not_fit(own_redis: None) -> None:
    fits = await reserve(customer(), _Postgres({}), prompt=200, cap=800)
    lowered = await reserve(customer(), _Postgres({}), prompt=200, cap=801)
    assert fits is not None
    assert lowered is not None
    assert (fits.cap, fits.lowered) == (800, False)
    assert (lowered.cap, lowered.lowered) == (800, True)


@needs_redis
async def test_pending_adds_up_every_held_call_of_its_own_mode(own_redis: None) -> None:
    who = customer()
    for tokens in (1, 2, 4):
        await customers.hold(payload(who, tokens, is_test=True))
    await customers.hold(payload(who, 100))
    assert await customers.pending(who.id, this_month(), is_test=True) == 7
    assert await customers.pending(who.id, this_month(), is_test=False) == 100


async def test_pending_reads_as_nothing_while_redis_is_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Down:
        def pipeline(self, **kwargs: Any) -> Any:
            raise ConnectionError("redis is down")

    monkeypatch.setattr(customers, "client", lambda purpose: Down())
    assert await customers.pending(ID, MONTH, is_test=False) == 0
