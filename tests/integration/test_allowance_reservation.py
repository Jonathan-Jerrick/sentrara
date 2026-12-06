"""Allowances are reserved before forwarding. Twelve parallel calls of about 12,000
tokens once took a 50,000-token customer to 72,108: the gateway only checked
whether the allowance was already spent. Now each call sets aside its prompt's
estimate and its answer cap atomically, a call that cannot fit is refused before
the provider, a cap that does not fit is lowered (never below the floor), and the
record settles the reservation to what was really used."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import httpx
import pytest
from sqlalchemy import select

from app.core.config import get_settings
from app.db.models import Application, CallRecord, EndUser
from app.db.redis import Purpose
from app.db.redis import client as redis_client
from app.db.session import session_scope
from app.modules.customers import service as customers
from tests.integration.conftest import application, drain, mint, owner, requires_db

pytestmark = [requires_db, pytest.mark.asyncio]

MODEL = "groq/openai/gpt-oss-20b"
LIMIT = 50_000
# Under the large-request size, so the per-key cap on large requests stays out
# of the way: about 6,000 tokens to the mock, which counts words.
WORDS = 6_000


async def setup(client: httpx.AsyncClient, **settings: Any) -> tuple[str, str]:
    await owner(client)
    app_id = await application(client)
    patched = await client.patch(
        f"/api/v1/applications/{app_id}",
        json={
            "default_monthly_allowance_tokens": LIMIT,
            # Out of the way: the burst is one customer on one key.
            "customer_rpm_limit": 0,
            "key_rate_limit_rpm": 1_000,
            **settings,
        },
    )
    assert patched.status_code == 200, patched.text
    return app_id, (await mint(client, app_id, mode="test"))["api_key"]


async def chat(
    http: httpx.AsyncClient, key: str, content: str, customer: str = "heavy", **extra: Any
) -> httpx.Response:
    return await http.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": customer},
        json={"model": MODEL, "messages": [{"role": "user", "content": content}], **extra},
    )


def heavy() -> str:
    return " ".join(["loan"] * WORDS) + f" {uuid.uuid4().hex}"


async def used(app_id: str, customer: str) -> int:
    """Written plus pending, as the gateway counts it."""
    async with session_scope() as db:
        application = await db.get(Application, uuid.UUID(app_id))
        row = (
            await db.execute(select(EndUser).where(EndUser.external_id == customer))
        ).scalar_one()
        assert application is not None
        return (await customers.allowance(db, application, row, is_test=True)).used


async def reserved(customer: str) -> int:
    async with session_scope() as db:
        row = (
            await db.execute(select(EndUser).where(EndUser.external_id == customer))
        ).scalar_one()
    redis = redis_client(Purpose.RATELIMIT)
    keys = [k async for k in redis.scan_iter(match=f"resv:{row.id}:*")]
    members = [m for k in keys for m in await redis.zrange(k, 0, -1)]
    return sum(int(m.rsplit(":", 1)[1]) for m in members)


async def test_parallel_calls_never_run_past_the_allowance(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    app_id, key = await setup(client)
    floor = get_settings().min_answer_cap_tokens
    for wave in (12, 50):
        answers = await asyncio.gather(*(chat(client, key, heavy()) for _ in range(wave)))
        codes = [a.status_code for a in answers]
        # Under a burst like this the record hand-off can miss its limit, and the
        # call is refused unforwarded, as designed: never a provider call unrecorded.
        assert set(codes) <= {200, 429, 503}, codes
        unrecorded = [a for a in answers if a.status_code == 503]
        assert all(a.json()["error"]["code"] == "recording_unavailable" for a in unrecorded)
        refused = [a for a in answers if a.status_code == 429]
        assert refused
        assert all(a.json()["error"]["code"] == "allowance_exhausted" for a in refused)
        # The estimate errs high and the floor is the most a last call may add.
        assert await used(app_id, "heavy") <= LIMIT + floor
        assert await reserved("heavy") == 0
    records = await drain()
    spent = sum(r["tokens_in"] + r["tokens_out"] for r in records)
    assert spent <= LIMIT + floor
    assert await used(app_id, "heavy") == spent
    # The refusals never reached the provider: no tokens, and the reason recorded.
    for row in records:
        if row["status"] == "refused":
            assert row["tokens_in"] == 0
            assert row["error_code"] == "allowance_exhausted"
            assert row["signals"]["reservation"] == "did_not_fit"


async def test_a_call_that_cannot_fit_is_refused_before_the_provider(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    app_id, key = await setup(client)
    async with session_scope() as db:
        application = await db.get(Application, uuid.UUID(app_id))
        assert application is not None
        application.default_monthly_allowance_tokens = 1_000
    refused = await chat(client, key, " ".join(["loan"] * 3_500))
    assert refused.status_code == 429
    error = refused.json()["error"]
    assert error["code"] == "allowance_exhausted"
    assert "resets_on" in error
    assert int(refused.headers["retry-after"]) >= 1
    (row,) = await drain()
    assert (row["status"], row["tokens_in"], row["tokens_out"]) == ("refused", 0, 0)


async def test_a_cap_that_does_not_fit_is_lowered_and_the_app_is_told(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    app_id, key = await setup(client, cap_answer_length=False)
    async with session_scope() as db:
        application = await db.get(Application, uuid.UUID(app_id))
        assert application is not None
        application.default_monthly_allowance_tokens = 1_000
    answered = await chat(client, key, "What is my EMI?", max_tokens=5_000)
    assert answered.status_code == 200
    lowered = int(answered.headers["x-sentrara-max-tokens-lowered"])
    # What is left after the prompt's estimate: 1,000 less about 17.
    assert 950 <= lowered < 1_000
    plenty = await chat(client, key, "What is my EMI?", max_tokens=20, customer="light")
    assert "x-sentrara-max-tokens-lowered" not in plenty.headers


async def test_a_streamed_call_settles_its_reservation(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    app_id, key = await setup(client)
    async with client.stream(
        "POST",
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {key}", "x-sentrara-user": "streamer"},
        json={
            "model": MODEL,
            "stream": True,
            "messages": [{"role": "user", "content": "Explain my EMI schedule"}],
        },
    ) as response:
        assert response.status_code == 200
        async for _ in response.aiter_bytes():
            pass
    # The record is written when the stream ends; drain waits for it.
    records = await drain()
    (row,) = records
    assert row["tokens_in"] + row["tokens_out"] > 0
    assert await reserved("streamer") == 0
    assert await used(app_id, "streamer") == row["tokens_in"] + row["tokens_out"]


async def test_the_worker_being_down_does_not_count_a_call_twice(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    app_id, key = await setup(client)
    for _ in range(3):
        assert (
            await chat(client, key, "When is my next EMI?", customer="patient")
        ).status_code == (200)
    # Not written yet: the calls count once, as pending, and nothing is reserved.
    pending = await used(app_id, "patient")
    assert pending > 0
    assert await reserved("patient") == 0
    records = await drain()
    real = sum(r["tokens_in"] + r["tokens_out"] for r in records)
    assert pending == real
    assert await used(app_id, "patient") == real


async def test_a_reservation_expires_on_its_own(client: httpx.AsyncClient, clean_db: None) -> None:
    """A gateway that dies mid-call cannot hold a customer's tokens for long."""
    app_id, key = await setup(client)
    assert (await chat(client, key, "hello", customer="ghost")).status_code == 200
    await drain()
    async with session_scope() as db:
        application = await db.get(Application, uuid.UUID(app_id))
        row = (await db.execute(select(EndUser).where(EndUser.external_id == "ghost"))).scalar_one()
        assert application is not None
        held = await customers.reserve(
            db, application, row, is_test=True, call_id=uuid.uuid4(),
            prompt_tokens=40_000, answer_cap=100, floor=64, ttl_s=1,
        )  # fmt: skip
        assert held is not None
        assert await reserved("ghost") == 40_100
        await asyncio.sleep(1.2)
        again = await customers.reserve(
            db, application, row, is_test=True, call_id=uuid.uuid4(),
            prompt_tokens=40_000, answer_cap=100, floor=64, ttl_s=60,
        )  # fmt: skip
        assert again is not None
        await customers.release_reservation(again)
    assert await reserved("ghost") == 0


async def test_refused_calls_leave_no_reservation_behind(
    client: httpx.AsyncClient, clean_db: None
) -> None:
    """A call blocked, failed or refused after reserving gives its tokens back."""
    _, key = await setup(client)
    failed = await client.post(
        "/v1/chat/completions",
        headers={
            "authorization": f"Bearer {key}",
            "x-sentrara-user": "unlucky",
            "x-mock-error": "500",
        },
        json={"model": MODEL, "messages": [{"role": "user", "content": "hello"}]},
    )
    assert failed.status_code >= 500
    assert await reserved("unlucky") == 0
    records = await drain()
    assert all(isinstance(r, dict) for r in records)
    async with session_scope() as db:
        assert (await db.execute(select(CallRecord))).scalars().all()
