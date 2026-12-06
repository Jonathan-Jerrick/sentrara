"""The worker's second write, and the tiles that read it.

`telemetry.detector_runs` exists to answer questions the ledger's JSONB cannot
answer cheaply: which detector is down, which never fires, which is eating the
latency budget. It is derived data, so the risk is not that it is lost — it can
be rebuilt — but that it is *wrong*, because a detector dashboard is believed
the same way a spend dashboard is. A detector reported as healthy while it has
been failing all week is worse than no tile at all.

Two properties are load-bearing and both are checked here. The telemetry is
written for exactly the records the ledger accepted, so a worker restart cannot
show up as a spike in detector activity that never happened. And a degraded
detector records a null score rather than a zero, because a zero is what a
working detector records when it looked and found nothing.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from sqlalchemy import Row, text

from app.db.session import session_scope
from app.modules.detect import runs as runs_module
from app.modules.detect.runs import record_runs
from app.modules.ledger.writer import append_batch
from tests.integration.conftest import application, owner, requires_db

pytestmark = [requires_db, pytest.mark.asyncio]


Scope = tuple[uuid.UUID, uuid.UUID]


async def an_application(client: httpx.AsyncClient, name: str = "Detect") -> Scope:
    """(organisation, application), with the client signed in as its Owner."""
    me = await owner(client)
    return uuid.UUID(me["organization"]["id"]), uuid.UUID(await application(client, name))


def payload(scope: Scope, **overrides: Any) -> dict[str, Any]:
    """A record the way the gateway emits one, detector evidence included."""
    body: dict[str, Any] = {
        "call_id": str(uuid.uuid4()),
        "organization_id": str(scope[0]),
        "application_id": str(scope[1]),
        "created_at": datetime.now(UTC).isoformat(),
        "provider": "groq",
        "model": "openai/gpt-oss-20b",
        "status": "ok",
        "tokens_in": 10,
        "tokens_out": 5,
        "cost_usd": "0.001",
        "latency_ms": 120.0,
        "prompt_sha256": "a" * 64,
        "risk_score": 0.0,
        "outcome": "allowed",
        "detectors": {
            "prompt": {
                "patterns": {"tier": 0, "version": "1", "ms": 0.4, "signals": {}},
                "injection": {
                    "tier": 1,
                    "version": "v2",
                    "ms": 41.2,
                    "signals": {"injection.classifier": 0.96},
                },
            },
            "response": {
                "patterns": {"tier": 0, "version": "1", "ms": 0.3, "signals": {}},
            },
        },
    }
    body.update(overrides)
    return body


async def drain(scope: Scope, records: list[dict[str, Any]]) -> int:
    """What the worker does per batch, in one transaction, as it does it."""
    async with session_scope() as db:
        accepted = await append_batch(db, scope[0], records)
        return await record_runs(db, records, accepted=accepted)


async def runs_for(scope: Scope) -> Sequence[Row[Any]]:
    async with session_scope() as db:
        return (
            await db.execute(
                text("""
                    SELECT detector, side, tier, latency_ms, score, signals, degraded, reason
                    FROM telemetry.detector_runs
                    WHERE organization_id = :org AND application_id = :app
                    ORDER BY side, detector
                """),
                {"org": scope[0], "app": scope[1]},
            )
        ).all()


# --------------------------------------------------------------------------
# the write
# --------------------------------------------------------------------------


async def test_one_row_per_detector_per_side(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    scope = await an_application(client)

    written = await drain(scope, [payload(scope)])

    assert written == 3
    rows = await runs_for(scope)
    assert [(r.detector, r.side) for r in rows] == [
        ("injection", "prompt"),
        ("patterns", "prompt"),
        ("patterns", "response"),
    ]


async def test_both_sides_survive_the_write(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """The prompt and the response both run `patterns`. Evidence keyed on the
    detector name alone would keep one of them and silently drop the other."""
    scope = await an_application(client)

    await drain(scope, [payload(scope)])

    sides = {(r.detector, r.side) for r in await runs_for(scope)}
    assert ("patterns", "prompt") in sides
    assert ("patterns", "response") in sides


async def test_the_detector_evidence_survives_into_the_ledger_row(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """The JSONB copy and the row copy are written from the same payload. If
    only one of them lands, the two halves of the dashboard disagree about
    what happened and there is no way to tell which is right."""
    scope = await an_application(client)
    record = payload(scope)

    await drain(scope, [record])

    async with session_scope() as db:
        stored = (
            await db.execute(
                text("SELECT detectors FROM ledger.call_records WHERE call_id = :call"),
                {"call": uuid.UUID(record["call_id"])},
            )
        ).scalar_one()

    assert stored["prompt"]["injection"]["signals"] == {"injection.classifier": 0.96}
    assert stored["response"]["patterns"]["signals"] == {}


async def test_a_redelivered_record_adds_no_second_row(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """A worker killed mid-batch has its entries redelivered. The ledger is
    idempotent on `call_id`; if the telemetry were not, a restart would read
    on the dashboard as a burst of detector activity that never occurred."""
    scope = await an_application(client)
    record = payload(scope)

    first = await drain(scope, [record])
    second = await drain(scope, [record])

    assert (first, second) == (3, 0)
    assert len(await runs_for(scope)) == 3


async def test_a_degraded_detector_records_no_score_rather_than_zero(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """Zero is what a working detector records when it found nothing. If a
    detector that never ran also recorded zero, an outage would average into
    the dashboard as a run of exceptionally clean traffic."""
    scope = await an_application(client)
    record = payload(
        scope,
        detectors={
            "prompt": {
                "injection": {
                    "tier": 1,
                    "version": "v2",
                    "ms": 0.1,
                    "signals": {},
                    "degraded": True,
                    "reason": "model not loaded",
                },
                "patterns": {"tier": 0, "version": "1", "ms": 0.4, "signals": {}},
            }
        },
    )

    await drain(scope, [record])

    rows = {r.detector: r for r in await runs_for(scope)}
    assert rows["injection"].degraded is True
    assert rows["injection"].score is None
    assert rows["injection"].reason == "model not loaded"
    # The one that did run, and found nothing, is a different statement.
    assert rows["patterns"].degraded is False
    assert float(rows["patterns"].score) == 0.0


async def test_a_record_with_no_detector_evidence_is_not_an_error(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """Records written before this existed, and any path that skips scanning,
    must still reach the ledger. Telemetry is derived; it may be absent."""
    scope = await an_application(client)

    written = await drain(scope, [payload(scope, detectors={})])

    assert written == 0
    assert await runs_for(scope) == []


async def test_a_failed_telemetry_write_does_not_cost_the_ledger_its_record(
    client: httpx.AsyncClient,
    clean_db: None,
    provider_accepts: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ledger is the product; this table can be rebuilt from it.

    Both are written in one transaction, and a failed statement poisons that
    transaction until something rolls back. Without the savepoint the caller
    could not commit the ledger row either, so the worker would dead-letter a
    batch of real call records over derived data.

    The forced failure is a `side` the check constraint refuses — the shape a
    future detector emitting something unexpected would take.
    """
    scope = await an_application(client)
    record = payload(scope)

    original = runs_module._rows_for
    monkeypatch.setattr(
        runs_module,
        "_rows_for",
        lambda p: [{**row, "side": "sideways"} for row in original(p)],
    )

    async with session_scope() as db:
        accepted = await append_batch(db, scope[0], [record])
        written = await runs_module.record_runs(db, [record], accepted=accepted)

    assert written == 0

    # The record itself committed, which is the property under test.
    async with session_scope() as db:
        survived = (
            await db.execute(
                text("SELECT count(*) FROM ledger.call_records WHERE call_id = :call"),
                {"call": uuid.UUID(record["call_id"])},
            )
        ).scalar_one()
    assert survived == 1
    assert await runs_for(scope) == []


# --------------------------------------------------------------------------
# the tiles
# --------------------------------------------------------------------------


async def test_the_dashboard_reports_firing_and_degraded_rates(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    scope = await an_application(client)

    # Four calls: the classifier fires on one, is down for one, and runs
    # clean on the other two.
    await drain(scope, [payload(scope)])
    await drain(
        scope,
        [
            payload(
                scope,
                detectors={
                    "prompt": {
                        "injection": {
                            "tier": 1,
                            "version": "v2",
                            "ms": 0.0,
                            "signals": {},
                            "degraded": True,
                            "reason": "budget exceeded",
                        }
                    }
                },
            )
        ],
    )
    for _ in range(2):
        await drain(
            scope,
            [
                payload(
                    scope,
                    detectors={
                        "prompt": {
                            "injection": {
                                "tier": 1,
                                "version": "v2",
                                "ms": 38.0,
                                "signals": {},
                            }
                        }
                    },
                )
            ],
        )

    response = await client.get(f"/api/v1/applications/{scope[1]}/metrics?days=7")
    assert response.status_code == 200
    tiles = {(row["detector"], row["side"]): row for row in response.json()["detectors"]}

    injection = tiles[("injection", "prompt")]
    assert injection["runs"] == 4
    assert injection["fired"] == 1
    assert injection["degraded"] == 1
    assert injection["fire_rate"] == 0.25
    assert injection["degraded_rate"] == 0.25
    assert injection["tier"] == 1
    # Timed over the runs that happened. Including the degraded one would
    # report the detector as faster precisely because it was broken.
    assert 30.0 < injection["p50_ms"] < 45.0


async def test_a_detector_that_never_ran_reports_no_latency_rather_than_zero(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """Zero renders as "0.00 ms", which reads as instant — so a detector that
    has been down all week would appear as the fastest one on the page."""
    scope = await an_application(client)
    await drain(
        scope,
        [
            payload(
                scope,
                detectors={
                    "prompt": {
                        "injection": {
                            "tier": 1,
                            "version": "v2",
                            "ms": 0.0,
                            "signals": {},
                            "degraded": True,
                            "reason": "model not loaded",
                        }
                    }
                },
            )
        ],
    )

    body = (await client.get(f"/api/v1/applications/{scope[1]}/metrics?days=7")).json()
    row = body["detectors"][0]

    assert row["degraded"] == 1
    assert row["p50_ms"] is None
    assert row["p95_ms"] is None


async def test_the_dashboard_reports_how_much_traffic_was_fully_scanned(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """A block rate of zero means nothing without this. It reads as "nothing
    bad arrived" when it may mean "nothing was looking"."""
    scope = await an_application(client)

    await drain(scope, [payload(scope, signals={"coverage": 1.0})])
    await drain(scope, [payload(scope, signals={"coverage": 0.5})])

    body = (await client.get(f"/api/v1/applications/{scope[1]}/metrics?days=7")).json()

    assert body["coverage"]["calls"] == 2
    assert body["coverage"]["fully_scanned"] == 1
    assert body["coverage"]["degraded_calls"] == 1
    assert body["coverage"]["mean_coverage"] == 0.75


async def test_an_application_with_no_traffic_reports_full_coverage(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """Zero calls is not zero coverage. A fresh application showing "0% scanned"
    would send someone looking for an outage that is not there."""
    scope = await an_application(client)

    body = (await client.get(f"/api/v1/applications/{scope[1]}/metrics?days=7")).json()

    assert body["detectors"] == []
    assert body["coverage"]["calls"] == 0
    assert body["coverage"]["mean_coverage"] == 1.0


async def test_one_applications_detector_runs_do_not_leak_into_another(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    """Two applications in one organisation, which is the case an
    `application_id` filter can actually get wrong — a cross-tenant request is
    refused by the route long before the query runs."""
    first = await an_application(client, "First")
    second = (first[0], uuid.UUID(await application(client, "Second")))

    await drain(second, [payload(second)])

    body = (await client.get(f"/api/v1/applications/{first[1]}/metrics?days=7")).json()
    assert body["detectors"] == []

    body = (await client.get(f"/api/v1/applications/{second[1]}/metrics?days=7")).json()
    assert {row["detector"] for row in body["detectors"]} == {"patterns", "injection"}


async def test_test_key_traffic_stays_out_of_the_metrics(
    client: httpx.AsyncClient, clean_db: None, provider_accepts: None
) -> None:
    scope = await an_application(client)
    await drain(scope, [payload(scope, signals={"coverage": 1.0})])
    await drain(scope, [payload(scope, is_test=True)])

    body = (await client.get(f"/api/v1/applications/{scope[1]}/metrics?days=7")).json()

    assert body["calls"] == 1
