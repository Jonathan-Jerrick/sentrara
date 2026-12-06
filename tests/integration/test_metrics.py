"""The dashboard's numbers, and the spend cap that one of them displays.

These matter because a dashboard is believed. A tile showing the wrong number
is worse than a missing tile: nobody goes and checks a figure that looks
plausible, and decisions get made on it.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from sqlalchemy import text

from app.db.session import session_scope
from tests.integration.conftest import application, connect, mint, owner, requires_db

pytestmark = [requires_db, pytest.mark.asyncio]

MODEL = "groq/openai/gpt-oss-20b"


async def application_with(client: httpx.AsyncClient, cap: str = "0") -> str:
    """An application whose Owner is signed in on `client`, with a monthly budget."""
    await owner(client)
    application_id = await application(client, "Metrics")
    patched = await client.patch(
        f"/api/v1/applications/{application_id}", json={"monthly_budget_usd": cap}
    )
    assert patched.status_code == 200, patched.text
    return application_id


async def record(application_id: str, **overrides: Any) -> None:
    """Write one ledger row directly.

    The pipeline is exercised elsewhere; what is under test here is the
    aggregation, and driving real traffic to produce a known distribution
    would make the assertions depend on a provider's behaviour.
    """
    row = {
        "app": application_id,
        "seq": overrides.get("seq", 1),
        "cost": overrides.get("cost", "0.001"),
        "outcome": overrides.get("outcome", "allowed"),
        "shadow": overrides.get("shadow"),
        "status": overrides.get("status", "ok"),
        "risk": overrides.get("risk", "0.0"),
        "latency": overrides.get("latency", "100"),
        "signals": overrides.get("signals", "{}"),
        "tokens_in": overrides.get("tokens_in", 10),
        "tokens_out": overrides.get("tokens_out", 5),
    }
    async with session_scope() as db:
        await db.execute(
            text("""
                INSERT INTO ledger.call_records (
                  call_id, created_at, organization_id, application_id, seq, provider,
                  model, status,
                  tokens_in, tokens_out, cost_usd, latency_ms, overhead_ms,
                  prompt_sha256, risk_score, outcome, shadow_outcome, signals,
                  prev_hash, row_hash
                ) VALUES (
                  gen_random_uuid(), now(),
                  (SELECT organization_id FROM identity.applications WHERE id = :app),
                  :app, :seq, 'groq', 'openai/gpt-oss-20b',
                  :status, :tokens_in, :tokens_out, :cost, :latency, 5,
                  repeat('a', 64), :risk, :outcome, :shadow, CAST(:signals AS jsonb),
                  repeat('0', 64), repeat('b', 64)
                )
            """),
            row,
        )


async def dashboard(client: httpx.AsyncClient, application_id: str) -> dict[str, Any]:
    response = await client.get(f"/api/v1/applications/{application_id}/metrics?days=7")
    assert response.status_code == 200
    body: dict[str, Any] = response.json()
    return body


# --------------------------------------------------------------------------
# the numbers
# --------------------------------------------------------------------------


async def test_an_empty_application_reports_zero_not_an_error(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """Percentiles over no rows return NULL, which becomes a 500 if nothing
    coalesces it. A new application hits this on its very first page load."""
    application_id = await application_with(client)

    body = await dashboard(client, application_id)

    assert body["calls"] == 0
    assert body["cost_usd"] == 0
    # No traffic means nothing measured, not a measurement of zero.
    assert body["latency"] == {
        "p50_ms": None,
        "p95_ms": None,
        "overhead_p50_ms": None,
        "overhead_p95_ms": None,
    }
    assert body["risk"] == [
        {"bucket": "0–0.2", "calls": 0},
        {"bucket": "0.2–0.4", "calls": 0},
        {"bucket": "0.4–0.6", "calls": 0},
        {"bucket": "0.6–0.8", "calls": 0},
        {"bucket": "0.8–1.0", "calls": 0},
    ]


async def test_outcomes_are_counted_separately(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    application_id = await application_with(client)
    await record(application_id, seq=1, outcome="allowed")
    await record(application_id, seq=2, outcome="flagged")
    await record(application_id, seq=3, outcome="blocked")
    await record(application_id, seq=4, outcome="redacted")

    body = await dashboard(client, application_id)

    assert body["calls"] == 4
    assert body["outcomes"] == {
        "allowed": 1,
        "flagged": 1,
        "redacted": 1,
        "blocked": 1,
        "refused": 0,
    }


async def test_would_block_excludes_calls_that_were_actually_blocked(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """`shadow_outcome` is written whether or not the policy could act, so an
    enforcing policy would otherwise report its own successful blocks as a
    warning about switching it on."""
    application_id = await application_with(client)
    # Actually blocked by an enforcing policy.
    await record(application_id, seq=1, outcome="blocked", shadow="blocked")
    # A shadow policy that only recorded what it would have done.
    await record(application_id, seq=2, outcome="allowed", shadow="blocked")

    body = await dashboard(client, application_id)

    assert body["outcomes"]["blocked"] == 1
    assert body["would_block"] == 1


async def test_spend_is_summed_and_compared_to_the_cap(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    application_id = await application_with(client, cap="0.0100")
    await record(application_id, seq=1, cost="0.0020")
    await record(application_id, seq=2, cost="0.0030")

    body = await dashboard(client, application_id)

    assert body["spend"]["month_to_date_usd"] == pytest.approx(0.005)
    assert body["spend"]["cap_usd"] == pytest.approx(0.01)
    assert body["spend"]["used_fraction"] == pytest.approx(0.5)


async def test_no_cap_reports_no_fraction_rather_than_zero(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """Zero means no ceiling, which a meter showing 0% would misrepresent as
    a limit of nothing."""
    application_id = await application_with(client, cap="0")
    await record(application_id, seq=1, cost="0.5")

    body = await dashboard(client, application_id)

    assert body["spend"]["used_fraction"] is None


async def test_findings_are_counted_by_kind(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """Unnested in SQL. Reading every row's JSON into Python to count them is
    the version that dies once the product is actually used."""
    application_id = await application_with(client)
    await record(application_id, seq=1, signals='{"findings": {"pii.email": {"prompt": 1}}}')
    await record(
        application_id,
        seq=2,
        signals='{"findings": {"pii.email": {"prompt": 1}, "secret.aws_access_key": {"prompt": 1}}}',
    )

    body = await dashboard(client, application_id)

    counts = {row["kind"]: row["calls"] for row in body["signals"]}
    assert counts == {"pii.email": 2, "secret.aws_access_key": 1}


async def test_the_risk_histogram_keeps_empty_buckets(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """A histogram with missing bars reads as a different distribution rather
    than as an empty one."""
    application_id = await application_with(client)
    await record(application_id, seq=1, risk="0.0")
    await record(application_id, seq=2, risk="1.0")

    body = await dashboard(client, application_id)

    assert len(body["risk"]) == 5
    assert body["risk"][0]["calls"] == 1
    assert body["risk"][4]["calls"] == 1
    assert sum(row["calls"] for row in body["risk"]) == 2


# --------------------------------------------------------------------------
# the cap the dashboard displays
# --------------------------------------------------------------------------


async def test_the_spend_cap_refuses_before_the_provider_is_called(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """A cap that is displayed but not enforced is a lie on the dashboard."""
    application_id = await application_with(client, cap="0.0010")
    await record(application_id, seq=1, cost="0.0020")

    await connect(client, application_id)
    gateway_key = (await mint(client, application_id, name="cap"))["api_key"]

    response = await client.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {gateway_key}", "x-sentrara-user": "cust_1"},
        json={"model": MODEL, "messages": [{"role": "user", "content": "anything at all"}]},
    )

    assert response.status_code == 402
    assert "monthly cap" in response.json()["error"]["message"]


async def test_under_the_cap_the_call_proceeds(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """The guard must not refuse everything, which a wrong comparison would."""
    application_id = await application_with(client, cap="1.0000")
    await record(application_id, seq=1, cost="0.0020")

    async with session_scope() as db:
        spent = (
            await db.execute(
                text("SELECT sum(cost_usd) FROM ledger.call_records WHERE application_id = :a"),
                {"a": application_id},
            )
        ).scalar_one()

    assert float(spent) < 1.0

    body = await dashboard(client, application_id)
    assert body["spend"]["used_fraction"] == pytest.approx(0.002)

    # And a real call under the cap goes through.
    await connect(client, application_id)
    gateway_key = (await mint(client, application_id, name="under-cap"))["api_key"]
    response = await client.post(
        "/v1/chat/completions",
        headers={"authorization": f"Bearer {gateway_key}", "x-sentrara-user": "cust_1"},
        json={"model": MODEL, "messages": [{"role": "user", "content": "anything at all"}]},
    )
    assert response.status_code == 200, response.text
