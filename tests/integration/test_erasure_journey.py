"""A customer's erasure, asked for through the API the way a company's app asks
for it (Demo Lender's "Delete everything"), reaching every place Sentrara held
them: the ledger's fields, the training store and an export waiting to be
downloaded."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import func, select

from app.db.models import CallRecord, Role, TrainingSample
from app.db.session import session_scope
from tests.integration.conftest import drain, owner, requires_db
from tests.integration.test_customer_safety import person
from tests.integration.test_privacy import CONSENT, needs_training, samples, training_on
from tests.integration.test_refusals_and_savings import live_app, live_key

pytestmark = [requires_db, pytest.mark.asyncio]

Browser = Callable[..., httpx.AsyncClient]


async def test_delete_everything_reaches_every_place_that_held_the_borrower(
    client: httpx.AsyncClient,
    clean_db: None,
    mock_provider: None,
    new_browser: Browser,
) -> None:
    await needs_training()
    me = await owner(client)
    org = me["organization"]["id"]
    await training_on(client)
    app_id = await live_app(client)
    key = await live_key(client, app_id)

    borrower = f"cust-demo-{secrets.token_hex(8)}"
    company = {"authorization": f"Bearer {key}", "x-sentrara-user": borrower}
    said = await client.post(
        "/v1/chat/completions",
        headers={**company, **CONSENT, "idempotency-key": secrets.token_hex(8)},
        json={"model": "groq/openai/gpt-oss-20b", "stream": True,
              "messages": [{"role": "user", "content": "When is my next EMI due?"}]},
    )  # fmt: skip
    assert said.status_code == 200, said.text
    assert "data: [DONE]" in said.text
    await drain()
    assert len(await samples(org)) == 1

    # An evidence pack queued before the erasure could hold the id.
    now = datetime.now(UTC)
    queued = await client.post(
        "/api/v1/exports",
        json={"kind": "evidence", "since": (now - timedelta(days=1)).isoformat(),
              "until": (now + timedelta(minutes=1)).isoformat()},
    )  # fmt: skip
    assert queued.status_code == 202, queued.text

    erased = await client.post(
        f"/v1/customers/{borrower}/data-requests", headers=company, json={"type": "erasure"}
    )
    assert erased.status_code == 201, erased.text

    privacy = await person(org, new_browser, Role.PRIVACY_OFFICER, "privacy-e")
    requests = (await privacy.get("/api/v1/privacy/requests")).json()
    (pending,) = [r for r in requests if r["customer_id"] == borrower and r["type"] == "erasure"]
    approved = await privacy.post(
        f"/api/v1/privacy/requests/{pending['id']}/approve", json={"reason": "identity_verified"}
    )
    assert approved.status_code == 200, approved.text
    await privacy.aclose()

    async with session_scope() as db:
        named = await db.scalar(
            select(func.count()).select_from(CallRecord).where(CallRecord.customer_id == borrower)
        )
        kept = await db.scalar(
            select(func.count()).select_from(CallRecord).where(CallRecord.application_id == app_id)
        )
        held = await db.scalar(select(func.count()).select_from(TrainingSample))
    assert named == 0
    # The call stays in the ledger, under a token, and the chain still verifies.
    assert kept == 1
    assert held == 0
    assert (await client.get("/api/v1/ledger/verify")).json()["valid"] is True
    exports = (await client.get("/api/v1/exports")).json()
    withdrawn = next(e for e in exports if e["id"] == queued.json()["id"])
    assert withdrawn["status"] == "expired"
