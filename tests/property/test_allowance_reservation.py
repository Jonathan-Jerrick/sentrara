"""A customer's allowance under any interleaving of reserve, settle, release,
the worker's write and a top-up, against the real Lua script in a real Redis.

The bound, from `customers.service._RESERVE`: a call is admitted only while
what is left covers its prompt estimate, and is granted as much of its answer
cap as fits but never less than the floor (`min(answer_cap,
min_answer_cap_tokens)`). So written + pending + reserved never passes the
limit (plus top-ups) by more than one floor: the "one estimate" is the floor
the last admitted call was allowed to run past the limit by.

That holds only if a settled call used no more than it reserved: at most its
prompt estimate in, at most its granted cap out. The gateway's estimate is
documented as conservative and the granted cap is sent as the provider's
ceiling, so settles here stay inside the reservation. A provider that bills
more than the estimate would add its excess on top; that is outside this code.

Only the Postgres reads are stubbed (written usage and top-ups), returning
what the machine has written. Needs REDIS_URL. Each example uses a fresh
customer id, and the rate-limit purpose is pointed at a logical database the
app never uses: the integration suite runs FLUSHDB on the usual one between
its tests, and a flush mid-example would read as reservations vanishing.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any, cast

import pytest
from hypothesis import event, settings
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    initialize,
    invariant,
    precondition,
    rule,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.errors import AllowanceExhausted
from app.db import redis as redis_module
from app.db.models import Application, EndUser
from app.modules.customers import service as customers

pytestmark = pytest.mark.skipif(
    not os.environ.get("REDIS_URL"), reason="needs REDIS_URL (the dev Redis)"
)

TTL_S = 600
# Outside the app's 0 to 4, and so outside anything another suite flushes.
OWN_DB = "15"


class _Scalar:
    def __init__(self, value: int) -> None:
        self.value = value

    def scalar_one(self) -> int:
        return self.value


class _Postgres:
    """The two reads `reserve` makes: the worker's written usage and top-ups."""

    def __init__(self) -> None:
        self.written = 0
        self.top_up = 0

    async def get(self, model: Any, key: Any) -> Any:
        return SimpleNamespace(tokens_in=self.written, tokens_out=0) if self.written else None

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> _Scalar:
        return _Scalar(self.top_up)


def counted(payloads: list[dict[str, Any]]) -> int:
    """Tokens these records add to the customer's usage, by the service's own rule."""
    return sum(customers._tokens(p) for p in payloads if customers._counts(p))


class Allowance(RuleBasedStateMachine):
    def __init__(self) -> None:
        super().__init__()
        self.patch = pytest.MonkeyPatch()
        self.patch.setenv("REDIS_DB_RATELIMIT", OWN_DB)
        get_settings.cache_clear()
        self.runner = asyncio.Runner()
        self.db = _Postgres()
        self.customer = EndUser(
            id=uuid.uuid4(),
            organization_id=uuid.uuid4(),
            application_id=uuid.uuid4(),
            external_id="property",
            allowance_override=None,
        )
        # Reserved and not yet settled or released: (reservation, prompt, granted).
        self.open: list[tuple[customers.Reservation, int, int]] = []
        # Settled reservations, kept to release again (which must do nothing).
        self.settled: list[customers.Reservation] = []
        # Recorded calls the worker has not written, and written but not yet released.
        self.pending: list[dict[str, Any]] = []
        self.committed: list[dict[str, Any]] = []
        self.limit = 0
        self.floor = 0
        self.application = Application(default_monthly_allowance_tokens=0)

    def run(self, coroutine: Any) -> Any:
        return self.runner.run(coroutine)

    @initialize(limit=st.integers(1, 20_000), floor=st.integers(1, 500))
    def start(self, limit: int, floor: int) -> None:
        self.limit, self.floor = limit, floor
        self.application = Application(default_monthly_allowance_tokens=limit)

    # --- reads -----------------------------------------------------------

    def keys(self) -> tuple[str, str]:
        month = customers.month_of(datetime.now(UTC))
        return (
            customers._pending_key(self.customer.id, month, False),
            customers._reservation_key(self.customer.id, month, False),
        )

    def held(self) -> tuple[int, int]:
        """Tokens pending and reserved in Redis, read in one round trip."""

        async def read() -> list[list[str]]:
            client = redis_module.client(redis_module.Purpose.RATELIMIT)
            async with client.pipeline(transaction=True) as pipe:
                for key in self.keys():
                    pipe.zrange(key, 0, -1)
                return cast(list[list[str]], await pipe.execute())

        pending, reserved = self.run(read())
        return (
            sum(int(m.rsplit(":", 1)[1]) for m in pending),
            sum(int(m.rsplit(":", 1)[1]) for m in reserved),
        )

    def used(self) -> int:
        return self.db.written + sum(self.held())

    # --- rules -------------------------------------------------------------

    @rule(prompt=st.integers(0, 4000), cap=st.integers(1, 4000))
    def reserve(self, prompt: int, cap: int) -> None:
        before = self.used()
        total = self.limit + self.db.top_up
        call_id = uuid.uuid4()
        try:
            reservation = self.run(
                customers.reserve(
                    cast(AsyncSession, self.db),
                    self.application,
                    self.customer,
                    is_test=False,
                    call_id=call_id,
                    prompt_tokens=prompt,
                    answer_cap=cap,
                    floor=self.floor,
                    ttl_s=TTL_S,
                )
            )
        except AllowanceExhausted:
            # Refused only when what is left does not cover the prompt.
            assert total - before < prompt
            event("refused")
            return
        assert reservation is not None
        assert total - before >= prompt
        assert min(cap, self.floor) <= reservation.cap <= cap
        self.open.append((reservation, prompt, reservation.cap))
        if reservation.lowered:
            event("cap lowered")
        if self.used() > total:
            event("granted the floor past the limit")

    @precondition(lambda self: self.open)
    @rule(data=st.data(), status=st.sampled_from(("ok", "error", "blocked")))
    def settle(self, data: st.DataObject, status: str) -> None:
        index = data.draw(st.integers(0, len(self.open) - 1), label="reservation")
        reservation, prompt, granted = self.open.pop(index)
        payload = {
            "call_id": reservation.member.rsplit(":", 1)[0],
            "end_user_id": str(self.customer.id),
            "created_at": datetime.now(UTC).isoformat(),
            "is_test": False,
            "status": status,
            "tokens_in": data.draw(st.integers(0, prompt), label="tokens_in"),
            "tokens_out": data.draw(st.integers(0, granted), label="tokens_out"),
        }
        self.run(customers.hold(payload, reservation))
        assert reservation.settled
        self.settled.append(reservation)
        self.pending.append(payload)

    @precondition(lambda self: self.open)
    @rule(data=st.data())
    def release(self, data: st.DataObject) -> None:
        index = data.draw(st.integers(0, len(self.open) - 1), label="reservation")
        reservation, _, _ = self.open.pop(index)
        self.run(customers.release_reservation(reservation))
        assert reservation.settled

    @precondition(lambda self: self.settled)
    @rule(data=st.data())
    def release_again(self, data: st.DataObject) -> None:
        # A call's cleanup runs after it settled; it must give nothing back twice.
        reservation = data.draw(st.sampled_from(self.settled), label="settled")
        self.run(customers.release_reservation(reservation))

    @precondition(lambda self: self.pending)
    @rule(data=st.data())
    def commit(self, data: st.DataObject) -> None:
        # The worker's transaction commits the usage first...
        payload = self.pending.pop(data.draw(st.integers(0, len(self.pending) - 1)))
        self.db.written += counted([payload])
        self.committed.append(payload)

    @precondition(lambda self: self.committed)
    @rule()
    def release_written(self) -> None:
        # ...and only then stops holding it, as the sequencer does.
        self.run(customers.release(self.committed))
        self.committed = []

    @rule(tokens=st.integers(1, 5000))
    def top_up(self, tokens: int) -> None:
        self.db.top_up += tokens

    # --- invariants --------------------------------------------------------

    @invariant()
    def never_past_the_limit_by_more_than_one_floor(self) -> None:
        if not self.limit:
            return
        pending, reserved = self.held()
        # Committed but not yet released is in both places for a moment; the
        # gateway over-counts it then (safe), but it was spent once.
        spent = self.db.written + counted(self.pending)
        assert spent + reserved <= self.limit + self.db.top_up + self.floor
        # And Redis holds exactly what the machine thinks it does.
        assert reserved == sum(prompt + granted for _, prompt, granted in self.open)
        assert pending == counted(self.pending + self.committed)

    def teardown(self) -> None:
        async def clean() -> None:
            if self.limit:
                await redis_module.client(redis_module.Purpose.RATELIMIT).delete(*self.keys())
            await redis_module.dispose()

        try:
            self.run(clean())
        finally:
            self.runner.close()
            self.patch.undo()
            get_settings.cache_clear()


Allowance.TestCase.settings = settings(settings(), stateful_step_count=25)
TestAllowance = Allowance.TestCase
